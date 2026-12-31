//! Dossier extrait sous un nom temporaire.
//!
//! Le système ne sait pas l'effacer seul si le programme meurt : un reste peut
//! survivre à un arrêt brutal.

use std::fs::{self, DirBuilder};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::publish::attempt;
use super::{patiently, temporary_path};
use crate::pipeline::output::durable::{sync_contents, sync_dir, sync_parent, unless_serious};
use crate::pipeline::output::ensure_dir_available;
use crate::pipeline::output::publication::{Fate, PublicationError, fate};
use crate::util::identity;
use crate::util::{Cancel, secure_delete};

/// Dossier temporaire, à supprimer avec [`Self::discard`] ou à la libération.
#[derive(Debug)]
pub(in crate::pipeline) struct PendingDir {
    temp: PathBuf,
    /// Le contenu porte son nom définitif, ou son état est inconnu : ne plus y toucher.
    settled: bool,
    /// Raison pour laquelle un dossier n'a pas pu être synchronisé.
    doubt: Option<io::Error>,
    /// Droits qu'un dossier ordinaire aurait eus ici.
    #[cfg(unix)]
    permissions: fs::Permissions,
}

impl PendingDir {
    /// Crée un dossier temporaire au nom aléatoire à côté de `output`.
    pub(in crate::pipeline) fn create(output: &Path) -> Result<Self> {
        let temp = temporary_path(output);
        let context = || format!("Création du dossier temporaire : {}", temp.display());
        #[cfg(unix)]
        let permissions = {
            // Mesurés sur un dossier vide, comme pour un fichier.
            let probe = temporary_path(output);
            fs::create_dir(&probe).with_context(context)?;
            let permissions = fs::metadata(&probe).map(|m| m.permissions());
            fs::remove_dir(&probe).with_context(context)?;
            permissions.with_context(context)?
        };
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&temp).with_context(context)?;
        Ok(Self {
            temp,
            settled: false,
            doubt: None,
            #[cfg(unix)]
            permissions,
        })
    }

    pub(in crate::pipeline) fn path(&self) -> &Path {
        &self.temp
    }

    /// Force l'écriture sur le disque de tout ce que le dossier contient.
    ///
    /// # Errors
    ///
    /// Échoue si un fichier ne peut pas être synchronisé, en cas d'erreur du disque ou si
    /// l'opération est annulée.
    pub(in crate::pipeline) fn sync(&mut self, cancel: &Cancel) -> Result<()> {
        // Sous Windows, donne un chemin sans limite de longueur.
        let root = self
            .temp
            .canonicalize()
            .with_context(|| format!("Synchronisation de : {}", self.temp.display()))?;
        self.doubt = sync_contents(&root, cancel)?;
        Ok(())
    }

    /// Donne au dossier son nom définitif, libre ou porté par un dossier vide. Son
    /// contenu doit déjà être synchronisé.
    ///
    /// # Errors
    ///
    /// [`PublicationError`] si le dossier est publié sans certitude. Après toute autre
    /// erreur, il ne l'est pas.
    pub(in crate::pipeline) fn persist(mut self, output: &Path) -> Result<()> {
        let context = || format!("Création de : {}", output.display());
        if let Err(e) = sync_dir(&self.temp) {
            self.doubt = Some(unless_serious(e).with_context(context)?);
        }
        #[cfg(unix)]
        let opened = fs::File::open(&self.temp).with_context(context)?;
        let identity = identity::of_path(&self.temp)
            .with_context(context)?
            .identity;
        // Sous Windows, renommer un dossier vers un fichier détruit ce fichier. Un
        // dossier vide réserve donc d'abord le nom, de façon atomique.
        let reserved = match fs::create_dir(output) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                ensure_dir_available(output, false)?;
                false
            }
            result => {
                result.with_context(context)?;
                true
            }
        };
        // Ne remplace jamais un dossier qui contient quelque chose.
        let renamed = attempt(output, || fs::rename(&self.temp, output));
        let doubt = match renamed {
            Ok(()) => self.doubt.take(),
            Err(cause) => match fate(identity, Some(&self.temp), output) {
                Fate::Published => Some(cause),
                Fate::NotPublished => {
                    if reserved {
                        let _ = fs::remove_dir(output); // Seulement s'il est vide.
                    }
                    return Err(cause).with_context(context);
                }
                Fate::Unknown => {
                    self.settled = true;
                    return Err(PublicationError::Unknown {
                        output: output.to_path_buf(),
                        temp: self.temp.clone(),
                        clear: true,
                        cause,
                    }
                    .into());
                }
            },
        };
        // À partir d'ici, ce contenu est celui de `output` : ne plus y toucher.
        self.settled = true;
        // Privé jusqu'ici, même si la publication échoue.
        #[cfg(unix)]
        let doubt = opened
            .set_permissions(self.permissions.clone())
            .and_then(|()| opened.sync_all())
            .err()
            .or(doubt);
        doubt
            .map_or(Ok(()), Err)
            .and_then(|()| sync_parent(output))
            .map_err(|cause| {
                let output = output.to_path_buf();
                PublicationError::Uncertain { output, cause }.into()
            })
    }

    /// Supprime le dossier et son contenu, créés par cette opération. Le contenu en clair est
    /// d'abord écrasé.
    pub(in crate::pipeline) fn discard(mut self) -> io::Result<()> {
        self.settled = true; // Un échec est annoncé, pas réessayé.
        overwrite_files(&self.temp);
        // `remove_dir_all` ne suit pas les liens symboliques.
        patiently(|| fs::remove_dir_all(&self.temp))
    }
}

impl Drop for PendingDir {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        overwrite_files(&self.temp);
        let _ = fs::remove_dir_all(&self.temp);
    }
}

/// Écrase et supprime les fichiers en clair de `dir`, au mieux. Ce qui échoue est
/// seulement supprimé ensuite.
fn overwrite_files(dir: &Path) {
    // Les liens ne sont pas suivis, et `secure_delete` les refuse.
    for entry in walkdir::WalkDir::new(dir).into_iter().flatten() {
        if entry.file_type().is_file() {
            let _ = secure_delete(entry.path());
        }
    }
}
