//! Fichier gardé ouvert entre sa vérification et sa destruction.
//!
//! ## Windows
//!
//! Le fichier est ouvert en refusant aux autres programmes de l'écrire, de le
//! renommer ou de le supprimer. Ce qui a été lu est donc ce qui sera détruit.
//! Non couverts : un fichier déjà projeté en mémoire par un autre programme, un
//! pilote, et un disque réseau (voir `pipeline::verify`).
//!
//! ## Linux et macOS
//!
//! Ces systèmes n'ont pas de verrou obligatoire : un autre programme peut toujours
//! écrire dans le fichier. Seul le remplacement de son nom est détecté.

use std::fs::{self, File, OpenOptions, Permissions};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;

use super::identity::{self, Identity};
use super::secure_delete::{allow_writing, overwrite_random, remove_emptied, truncate_to_zero};

/// Fichier ordinaire ouvert et, sous Windows, verrouillé.
#[derive(Debug)]
pub(crate) struct LockedFile {
    path: PathBuf,
    file: File,
    identity: Identity,
    /// Droits d'origine d'un fichier en lecture seule, rendus s'il est gardé.
    read_only: Option<Permissions>,
}

impl LockedFile {
    /// Ouvre `path`. Refuse un lien, un dossier et un fichier qui a plusieurs noms.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("Fichier inaccessible : {}", path.display()))?;
        anyhow::ensure!(
            metadata.is_file(),
            "Un lien ou un dossier ne peut pas être supprimé comme un fichier : {}",
            path.display()
        );
        let read_only = Some(metadata.permissions()).filter(Permissions::readonly);
        if let Some(permissions) = &read_only {
            allow_writing(path, permissions.clone())?;
        }

        let opened = open_exclusively(path).and_then(|file| {
            let identity = identity::of_file(&file)?.identity;
            Ok((file, identity))
        });
        let (file, identity) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                if let Some(permissions) = read_only {
                    // L'erreur d'ouverture prime sur celle-ci.
                    let _ = fs::set_permissions(path, permissions);
                }
                return Err(e).with_context(|| {
                    format!(
                        "Fichier protégé ou utilisé par un autre programme : {}",
                        path.display()
                    )
                });
            }
        };
        let locked = Self {
            path: path.to_path_buf(),
            file,
            identity,
            read_only,
        };
        // Un lien a pu remplacer le fichier entre le contrôle et l'ouverture.
        locked.ensure_in_place()?;
        Ok(locked)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Le fichier ouvert. Sa position de lecture est partagée.
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// Force l'écriture du contenu sur le disque.
    pub(crate) fn sync(&self) -> Result<()> {
        #[cfg(test)]
        anyhow::ensure!(!SYNC_FAILS.get(), "Synchronisation refusée (test)");
        self.file
            .sync_all()
            .with_context(|| format!("Synchronisation de : {}", self.path.display()))
    }

    /// Vérifie que le chemin désigne toujours ce fichier, sous ce seul nom.
    ///
    /// Vrai à cet instant seulement, sauf sous Windows où le verrou le maintient.
    /// Même là, un second nom (lien physique) peut encore apparaître ensuite.
    pub(crate) fn ensure_in_place(&self) -> Result<()> {
        let shown = self.path.display();
        let found =
            identity::of_path(&self.path).with_context(|| format!("Fichier disparu : {shown}"))?;
        anyhow::ensure!(
            found.identity == self.identity,
            "Fichier remplacé pendant l'opération : {shown}"
        );
        let links = identity::of_file(&self.file)
            .with_context(|| format!("Lecture de : {shown}"))?
            .links;
        anyhow::ensure!(
            links == 1,
            "Ce fichier a plusieurs noms (liens physiques), et l'écraser détruirait \
             aussi les autres : {shown}"
        );
        Ok(())
    }

    /// Écrase le fichier ouvert, puis le supprime.
    pub(crate) fn destroy(mut self, pb: Option<&ProgressBar>) -> Result<()> {
        self.ensure_in_place()?;
        let size = self.file.metadata().context("Lecture de la taille")?.len();
        if size > 0 {
            // Passe unique : données aléatoires + fsync.
            overwrite_random(&self.file, size, pb).context("Écrasement aléatoire échoué")?;
            // Troncature à 0 (retire la taille réelle des métadonnées).
            truncate_to_zero(&self.file).context("Troncature échouée")?;
        }
        self.read_only = None;
        let (path, identity) = (std::mem::take(&mut self.path), self.identity);
        // Le verrou empêche aussi de supprimer. Le contenu est déjà détruit, et
        // l'identité est recontrôlée.
        drop(self);
        remove_emptied(&path, identity)
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        if let Some(permissions) = self.read_only.take() {
            // Au mieux : le contenu est intact, seule la protection manquerait.
            let _ = self.file.set_permissions(permissions);
        }
    }
}

fn open_exclusively(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// Les autres peuvent lire, mais ni écrire, ni renommer, ni supprimer.
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    let file = options.open(path)?;
    // Verrou volontaire : seul un autre cryptfile le respecte.
    #[cfg(unix)]
    if matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)) {
        return Err(std::io::ErrorKind::ResourceBusy.into());
    }
    Ok(file)
}

#[cfg(test)]
thread_local! {
    /// Simule un disque qui refuse la synchronisation.
    pub(crate) static SYNC_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod tests;
