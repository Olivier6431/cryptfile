//! Sorties temporaires, renommées une fois complètes.
//!
//! Elles sont illisibles pour les autres utilisateurs (Unix) ou les autres
//! programmes (Windows) pendant l'écriture, et supprimées à la libération.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use rand::RngCore;

use super::{already_exists, ensure_dir_available};
use crate::util::Leftover;

pub(super) const PREFIX: &str = ".cryptfile-";
pub(super) const SUFFIX: &str = ".tmp";

/// Nom aléatoire dans le dossier de `output`.
fn temporary_path(output: &Path) -> PathBuf {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let number = u64::from_le_bytes(bytes);
    output.with_file_name(format!("{PREFIX}{number:016x}{SUFFIX}"))
}

/// Fichier temporaire, supprimé à la libération s'il n'a pas été validé.
#[derive(Debug)]
pub(in crate::pipeline) struct PendingOutput {
    temp: PathBuf,
    /// Droits qu'un fichier ordinaire aurait eus ici.
    #[cfg(unix)]
    permissions: fs::Permissions,
}

#[cfg(test)]
thread_local! {
    /// Nombre de fichiers temporaires créés par ce thread.
    pub(in crate::pipeline) static CREATED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl PendingOutput {
    /// Crée un fichier temporaire au nom aléatoire dans le dossier de `output`.
    pub(in crate::pipeline) fn create(output: &Path) -> Result<(Self, File)> {
        let temp = temporary_path(output);
        let context = || format!("Création du fichier temporaire : {}", temp.display());
        #[cfg(unix)]
        let permissions = usual_permissions(output).with_context(context)?;
        let file = create_private(&temp).with_context(context)?;
        // Au mieux : signale aux autres cryptfile que ce fichier est utilisé.
        #[cfg(unix)]
        let _ = file.try_lock();
        #[cfg(test)]
        CREATED.set(CREATED.get() + 1);
        Ok((
            Self {
                temp,
                #[cfg(unix)]
                permissions,
            },
            file,
        ))
    }

    pub(in crate::pipeline) fn path(&self) -> &Path {
        &self.temp
    }

    /// Donne au fichier son nom définitif. Son contenu doit déjà être synchronisé
    /// et son handle fermé.
    ///
    /// Le nom définitif n'apparaît qu'avec le contenu complet, sauf sur un système de
    /// fichiers sans liens physiques (FAT) : il est alors réservé juste avant.
    pub(in crate::pipeline) fn persist(self, output: &Path, overwrite: bool) -> Result<()> {
        let context = || format!("Création de : {}", output.display());
        #[cfg(unix)]
        fs::set_permissions(&self.temp, self.permissions.clone()).with_context(context)?;
        if overwrite {
            patiently(|| fs::rename(&self.temp, output)).with_context(context)?;
            sync_parent(output);
            return Ok(());
        }
        // Contrairement à un renommage, échoue si le nom est déjà pris.
        match fs::hard_link(&self.temp, output) {
            Ok(()) => {
                sync_parent(output);
                patiently(|| fs::remove_file(&self.temp)).map_err(|e| {
                    Leftover(format!(
                        "« {} » est complet, mais son nom temporaire n'a pas pu être \
                         retiré ({e}) : {}",
                        output.display(),
                        self.temp.display()
                    ))
                })?;
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(already_exists(output)),
            Err(_) => self.persist_by_reservation(output),
        }
    }

    /// Réserve le nom de façon atomique : un fichier apparu pendant le traitement
    /// n'est jamais écrasé.
    fn persist_by_reservation(self, output: &Path) -> Result<()> {
        let context = || format!("Création de : {}", output.display());
        File::create_new(output).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => already_exists(output),
            _ => anyhow::Error::new(e).context(context()),
        })?;
        if let Err(e) = patiently(|| fs::rename(&self.temp, output)) {
            let _ = fs::remove_file(output); // Notre réservation, vide.
            return Err(e).with_context(context);
        }
        sync_parent(output);
        Ok(())
    }
}

impl Drop for PendingOutput {
    fn drop(&mut self) {
        // Sans effet après `persist` : ce nom n'existe plus.
        let _ = patiently(|| fs::remove_file(&self.temp));
    }
}

/// Dossier temporaire, à supprimer avec [`Self::discard`] ou à la libération.
#[derive(Debug)]
pub(in crate::pipeline) struct PendingDir {
    temp: PathBuf,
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
            #[cfg(unix)]
            permissions,
        })
    }

    pub(in crate::pipeline) fn path(&self) -> &Path {
        &self.temp
    }

    /// Donne au dossier son nom définitif, libre ou porté par un dossier vide.
    pub(in crate::pipeline) fn persist(self, output: &Path) -> Result<()> {
        let context = || format!("Création de : {}", output.display());
        #[cfg(unix)]
        fs::set_permissions(&self.temp, self.permissions.clone()).with_context(context)?;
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
        if let Err(e) = patiently(|| fs::rename(&self.temp, output)) {
            if reserved {
                let _ = fs::remove_dir(output); // Seulement s'il est vide.
            }
            return Err(e).with_context(context);
        }
        sync_parent(output);
        Ok(())
    }

    /// Supprime le dossier et son contenu, créés par cette opération.
    pub(in crate::pipeline) fn discard(self) -> io::Result<()> {
        // `remove_dir_all` ne suit pas les liens symboliques.
        patiently(|| fs::remove_dir_all(&self.temp))
    }
}

impl Drop for PendingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp);
    }
}

/// Crée un fichier que personne d'autre ne peut lire pendant son écriture.
fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    // Aucun partage : ni lecture, ni écriture, ni suppression.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
    options.open(path)
}

/// Droits donnés par le système à un nouveau fichier : mesurés sur un fichier vide,
/// car les lire autrement demande du code `unsafe`.
#[cfg(unix)]
fn usual_permissions(output: &Path) -> io::Result<fs::Permissions> {
    let probe = temporary_path(output);
    let permissions = File::create_new(&probe)?
        .metadata()
        .map(|m| m.permissions());
    fs::remove_file(&probe)?;
    permissions
}

/// Recommence quelques secondes : sous Windows, un antivirus ou l'indexation ouvre
/// souvent un fichier qui vient d'être écrit.
fn patiently(mut action: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let mut wait = Duration::from_millis(20);
    loop {
        match action() {
            Err(e)
                if cfg!(windows) && wait < Duration::from_secs(2) && is_temporary_refusal(&e) =>
            {
                std::thread::sleep(wait);
                wait = wait.saturating_mul(2);
            }
            result => return result,
        }
    }
}

fn is_temporary_refusal(error: &io::Error) -> bool {
    /// `ERROR_SHARING_VIOLATION` : le fichier est ouvert ailleurs.
    const SHARING_VIOLATION: i32 = 32;
    error.kind() == io::ErrorKind::PermissionDenied
        || error.raw_os_error() == Some(SHARING_VIOLATION)
}

/// Synchronise le renommage lui-même (best-effort, inutile sous Windows).
fn sync_parent(output: &Path) {
    if cfg!(unix) {
        let parent = output.parent().filter(|p| !p.as_os_str().is_empty());
        if let Ok(dir) = File::open(parent.unwrap_or(Path::new("."))) {
            let _ = dir.sync_all();
        }
    }
}

#[cfg(test)]
mod tests;
