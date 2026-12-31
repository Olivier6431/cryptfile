//! Synchronisation d'une sortie : contenu, dossiers et noms.
//!
//! Synchroniser un fichier n'enregistre pas toujours son nom, qui appartient à son
//! dossier. Les garanties dépendent du système :
//!
//! - **Linux** : `fsync` sur les fichiers, puis sur chaque dossier.
//! - **macOS** : `F_FULLFSYNC`, que certains systèmes de fichiers refusent.
//! - **Windows** : `FlushFileBuffers`. Son effet sur un fichier est documenté. Il est
//!   accepté pour un dossier, mais Microsoft ne documente pas de garantie sur les noms.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use anyhow::{Context, Result};
use walkdir::{DirEntry, WalkDir};

use super::pending::patiently;
use super::publication::PublicationError;
use crate::util::Cancel;
#[cfg(test)]
use crate::util::faults::{self, Point};

/// Synchronise tout ce que contient `root`, du plus profond au moins profond, mais pas
/// `root` lui-même. Les liens ne sont pas suivis.
///
/// Retourne la raison pour laquelle un dossier n'a pas pu être synchronisé, si son
/// système de fichiers ou ses droits ne le permettent pas.
///
/// # Errors
///
/// Échoue si un fichier ne peut pas être synchronisé, en cas d'erreur du disque ou si
/// l'opération est annulée.
pub(super) fn sync_contents(root: &Path, cancel: &Cancel) -> Result<Option<io::Error>> {
    let mut doubt = None;
    for entry in WalkDir::new(root).min_depth(1).contents_first(true) {
        cancel.check()?;
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                let context = format!("Relecture de : {}", root.display());
                doubt = Some(unless_serious(e.into()).context(context)?);
                continue;
            }
        };
        let path = entry.path();
        let context = || format!("Synchronisation de : {}", path.display());
        if entry.file_type().is_file() {
            sync_file(&entry).with_context(context)?;
        } else if entry.file_type().is_dir()
            && let Err(e) = sync_dir(path)
        {
            doubt = Some(unless_serious(e).with_context(context)?);
        }
    }
    Ok(doubt)
}

/// Synchronise un dossier qui existait déjà, rempli directement sous son nom définitif.
///
/// # Errors
///
/// [`PublicationError::Uncertain`] si un dossier n'a pas pu être synchronisé, et mêmes
/// cas que [`sync_contents`].
pub(in crate::pipeline) fn sync_existing(output: &Path, cancel: &Cancel) -> Result<()> {
    let doubt = sync_contents(output, cancel)?;
    let own = sync_dir(output).err();
    doubt.or(own).map_or(Ok(()), |cause| {
        let output = output.to_path_buf();
        Err(PublicationError::Uncertain { output, cause }.into())
    })
}

/// Rend `error` si elle dit seulement que ce dossier ne peut pas être synchronisé ici.
///
/// # Errors
///
/// Rend les autres erreurs, comme celles du disque.
pub(super) fn unless_serious(error: io::Error) -> io::Result<io::Error> {
    match error.kind() {
        io::ErrorKind::Unsupported
        | io::ErrorKind::InvalidInput
        | io::ErrorKind::PermissionDenied => Ok(error),
        _ => Err(error),
    }
}

/// Synchronise un fichier fermé par la crate `tar`, qui ne rend pas le fichier ouvert.
fn sync_file(entry: &DirEntry) -> io::Result<()> {
    #[cfg(test)]
    faults::check(Point::File, entry.path())?;
    let path = entry.path();
    let permissions = entry.metadata()?.permissions();
    if can_open(&permissions) {
        return patiently(|| open_file(path)?.sync_all());
    }
    // Lecture seule sous Windows, ou illisible sous Unix : autorisé le temps d'ouvrir.
    allow_access(path, permissions.clone())?;
    let restored = patiently(|| {
        let file = open_file(path)?;
        file.set_permissions(permissions.clone())?;
        // Après les droits, pour les enregistrer aussi.
        file.sync_all()
    });
    if restored.is_err() {
        // L'erreur de synchronisation prime sur celle-ci.
        let _ = fs::set_permissions(path, permissions);
    }
    restored
}

/// Windows ne synchronise qu'un fichier ouvert en écriture.
fn open_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(cfg!(unix))
        .write(cfg!(windows))
        .open(path)
}

#[cfg(windows)]
fn can_open(permissions: &fs::Permissions) -> bool {
    !permissions.readonly()
}

#[cfg(unix)]
fn can_open(permissions: &fs::Permissions) -> bool {
    use std::os::unix::fs::PermissionsExt;
    permissions.mode() & 0o400 != 0
}

#[cfg(windows)]
// Sous Windows, retire seulement l'attribut « lecture seule ».
#[allow(clippy::permissions_set_readonly_false)]
fn allow_access(path: &Path, mut permissions: fs::Permissions) -> io::Result<()> {
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
}

#[cfg(unix)]
fn allow_access(path: &Path, mut permissions: fs::Permissions) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    permissions.set_mode(permissions.mode() | 0o400);
    fs::set_permissions(path, permissions)
}

/// Synchronise un dossier : les noms qu'il contient.
pub(super) fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    faults::check(Point::Folder, path)?;
    flush_dir(path)
}

/// Synchronise le dossier qui contient `output` : son nom définitif.
pub(super) fn sync_parent(output: &Path) -> io::Result<()> {
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or(Path::new("."));
    #[cfg(test)]
    faults::check(Point::Parent, parent)?;
    flush_dir(parent)
}

#[cfg(unix)]
fn flush_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(windows)]
fn flush_dir(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    /// Permet d'ouvrir un dossier.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// Droits de créer un fichier ou un dossier. L'un des deux suffit à Windows, et
    /// il a fallu l'un des deux pour écrire ici.
    const FILE_ADD_FILE: u32 = 2;
    const FILE_ADD_SUBDIRECTORY: u32 = 4;

    let open = |access| {
        OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    };
    patiently(|| {
        open(FILE_ADD_SUBDIRECTORY)
            .or_else(|_| open(FILE_ADD_FILE))?
            .sync_all()
    })
}

#[cfg(test)]
mod tests;
