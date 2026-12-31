//! Sorties temporaires, qui ne prennent leur nom définitif qu'une fois complètes.
//!
//! Elles sont illisibles pour les autres utilisateurs (Unix) ou les autres
//! programmes (Windows) pendant l'écriture. Si possible, le système les efface
//! lui-même quand le programme meurt (voir [`vanishing`]). Un contenu en clair
//! abandonné est écrasé avant d'être supprimé.

mod dir;
mod publish;
mod vanishing;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use rand::RngCore;

pub(in crate::pipeline) use dir::PendingDir;

use crate::util::identity::{self, Identity};
use crate::util::secure_delete;
use crate::util::secure_delete::overwrite_random;

use super::durable::is_unsupported;
#[cfg(test)]
use crate::util::faults::{self, Point};
#[cfg(test)]
use crate::util::locked_file::SYNC_FAILS;

pub(super) const PREFIX: &str = ".cryptfile-";
pub(super) const SUFFIX: &str = ".tmp";

/// Nom aléatoire dans le dossier de `output`.
fn temporary_path(output: &Path) -> PathBuf {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let number = u64::from_le_bytes(bytes);
    output.with_file_name(format!("{PREFIX}{number:016x}{SUFFIX}"))
}

/// Nature d'une sortie, qui décide de son nettoyage en cas d'abandon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::pipeline) enum Contents {
    /// Contenu déchiffré : écrasé avant d'être supprimé.
    Clear,
    /// Contenu chiffré : seulement supprimé.
    Encrypted,
}

/// Fichier temporaire, effacé à la libération s'il n'a pas été validé.
#[derive(Debug)]
pub(in crate::pipeline) struct PendingOutput {
    /// `None` une fois fermé, juste avant un renommage.
    file: Option<File>,
    temp: PathBuf,
    /// Le système efface ce fichier dès sa fermeture, même après un arrêt brutal.
    vanishing: bool,
    contents: Contents,
    /// Le contenu porte son nom définitif, ou son état est inconnu : ne plus y toucher.
    settled: bool,
    /// Raison pour laquelle le contenu n'a pas pu être synchronisé.
    doubt: Option<io::Error>,
    /// Retrouve ce fichier, quel que soit son nom.
    identity: Identity,
    /// Droits qu'un fichier ordinaire aurait eus ici.
    #[cfg(unix)]
    permissions: fs::Permissions,
}

#[cfg(test)]
thread_local! {
    /// Nombre de fichiers temporaires créés par ce thread.
    pub(in crate::pipeline) static CREATED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Nombre de contenus en clair que ce thread a écrasés.
    pub(in crate::pipeline) static OVERWRITTEN: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl PendingOutput {
    /// Crée un fichier temporaire dans le dossier de `output`.
    pub(in crate::pipeline) fn create(output: &Path, contents: Contents) -> Result<Self> {
        Self::create_with(output, contents, vanishing::is_supported(output))
    }

    fn create_with(output: &Path, contents: Contents, vanishing: bool) -> Result<Self> {
        let temp = temporary_path(output);
        let context = || format!("Création du fichier temporaire : {}", temp.display());
        #[cfg(unix)]
        let permissions = usual_permissions(output).with_context(context)?;
        let file = if vanishing {
            vanishing::create(&temp)
        } else {
            create_private(&temp)
        }
        .with_context(context)?;
        let identity = identity::of_file(&file).with_context(context)?.identity;
        // Au mieux : signale aux autres cryptfile que ce fichier est utilisé.
        #[cfg(unix)]
        let _ = file.try_lock();
        #[cfg(test)]
        CREATED.set(CREATED.get() + 1);
        Ok(Self {
            file: Some(file),
            temp,
            vanishing,
            contents,
            settled: false,
            doubt: None,
            identity,
            #[cfg(unix)]
            permissions,
        })
    }

    /// Le fichier à écrire.
    pub(in crate::pipeline) fn file(&self) -> Result<&File> {
        self.file.as_ref().context("Fichier temporaire déjà fermé")
    }

    /// Force l'écriture du contenu sur le disque.
    ///
    /// Si le système de fichiers ne sait pas le faire, la publication sera incertaine.
    ///
    /// # Errors
    ///
    /// Échoue en cas d'erreur du disque.
    pub(in crate::pipeline) fn sync(&mut self) -> Result<()> {
        #[cfg(test)]
        anyhow::ensure!(!SYNC_FAILS.get(), "Synchronisation refusée (test)");
        #[cfg(test)]
        let result = faults::check(Point::File, &self.temp).and(self.file()?.sync_all());
        #[cfg(not(test))]
        let result = self.file()?.sync_all();
        match result {
            Err(e) if is_unsupported(&e) => self.doubt = Some(e),
            result => result.context("Synchronisation du fichier de sortie")?,
        }
        Ok(())
    }

    /// Écrase le contenu en clair encore ouvert, au mieux.
    fn overwrite(&self) {
        if let Some(file) = &self.file
            && let Ok(metadata) = file.metadata()
        {
            let _result = overwrite_random(file, metadata.len(), None);
            #[cfg(test)]
            OVERWRITTEN.set(OVERWRITTEN.get() + usize::from(_result.is_ok()));
        }
    }
}

impl Drop for PendingOutput {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if self.contents == Contents::Clear {
            self.overwrite();
        }
        let closed_before = self.file.take().is_none();
        if self.vanishing {
            return; // Effacé par la fermeture.
        }
        if closed_before && self.contents == Contents::Clear && secure_delete(&self.temp).is_ok() {
            return;
        }
        let _ = patiently(|| fs::remove_file(&self.temp));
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
pub(super) fn patiently(mut action: impl FnMut() -> io::Result<()>) -> io::Result<()> {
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

#[cfg(test)]
mod tests;
