//! Synchronisation d'une sortie : contenu, dossiers et noms.
//!
//! Synchroniser un fichier n'enregistre pas toujours son nom, qui appartient à son
//! dossier. Les garanties dépendent du système :
//!
//! - **Linux** : `fsync` sur les fichiers, puis sur chaque dossier.
//! - **macOS** : `F_FULLFSYNC`, que certains systèmes de fichiers refusent.
//! - **Windows** : `FlushFileBuffers`. Son effet sur un fichier est documenté. Il est
//!   accepté pour un dossier, mais Microsoft ne documente pas de garantie sur les noms.

use std::collections::BTreeSet;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use walkdir::WalkDir;

use super::pending::patiently;
use super::publication::PublicationError;
use crate::util::Cancel;
#[cfg(test)]
use crate::util::faults::{self, Point};

/// Synchronise tout ce que contient `root`, du plus profond au moins profond, mais pas
/// `root` lui-même. Les liens ne sont pas suivis.
///
/// Retourne la raison pour laquelle un élément n'a pas pu être synchronisé, si son
/// système de fichiers ou les droits d'un dossier ne le permettent pas.
///
/// # Errors
///
/// Échoue en cas d'erreur du disque, si un fichier ne peut pas être ouvert ou si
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
        let metadata = entry.metadata().map_err(io::Error::from);
        doubt = sync_element(entry.path(), metadata)?.or(doubt);
    }
    Ok(doubt)
}

/// Synchronise un élément selon son genre. Un lien l'est avec son dossier.
fn sync_element(path: &Path, metadata: io::Result<Metadata>) -> Result<Option<io::Error>> {
    let context = || format!("Synchronisation de : {}", path.display());
    let metadata = metadata.with_context(context)?;
    let refusal = if metadata.is_file() {
        match sync_file(path, metadata.permissions()) {
            Err(e) if is_unsupported(&e) => Some(e),
            result => {
                result.with_context(context)?;
                None
            }
        }
    } else if metadata.is_dir() {
        let failure = sync_dir(path).err().map(unless_serious);
        failure.transpose().with_context(context)?
    } else {
        None
    };
    Ok(refusal)
}

/// Synchronise les éléments `written` d'un dossier qui existait déjà, et les dossiers
/// qui les contiennent. Les autres éléments ne sont pas touchés.
///
/// # Errors
///
/// [`PublicationError::Uncertain`] si un élément n'a pas pu être synchronisé, et mêmes
/// cas que [`sync_contents`].
pub(in crate::pipeline) fn sync_existing(
    output: &Path,
    written: &[PathBuf],
    cancel: &Cancel,
) -> Result<()> {
    let root = output
        .canonicalize()
        .with_context(|| format!("Accès à : {}", output.display()))?;
    let mut doubt = None;
    let mut dirs = BTreeSet::from([root.as_path()]);
    for path in written {
        cancel.check()?;
        let metadata = fs::symlink_metadata(path);
        if metadata.as_ref().is_ok_and(Metadata::is_dir) {
            dirs.insert(path);
        } else {
            doubt = sync_element(path, metadata)?.or(doubt);
        }
        let parents = path.ancestors().skip(1);
        dirs.extend(parents.take_while(|parent| parent.starts_with(&root)));
    }
    // Dans l'ordre inverse, un dossier vient après tout ce qu'il contient.
    for dir in dirs.into_iter().rev() {
        cancel.check()?;
        doubt = sync_element(dir, fs::symlink_metadata(dir))?.or(doubt);
    }
    doubt.map_or(Ok(()), |cause| {
        let output = output.to_path_buf();
        Err(PublicationError::Uncertain { output, cause }.into())
    })
}

/// Vrai si le système ou le système de fichiers ne sait pas faire cette synchronisation,
/// contrairement à une erreur du disque.
pub(super) fn is_unsupported(error: &io::Error) -> bool {
    /// Codes que la bibliothèque standard ne classe pas : `ERROR_INVALID_FUNCTION` et
    /// `ERROR_NOT_SUPPORTED` sous Windows, `ENOTTY` sous Unix.
    const OTHER_CODES: &[i32] = if cfg!(windows) { &[1, 50] } else { &[25] };
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
    ) || error
        .raw_os_error()
        .is_some_and(|code| OTHER_CODES.contains(&code))
}

/// Rend `error` si elle dit seulement que ce dossier ne peut pas être synchronisé ici.
///
/// # Errors
///
/// Rend les autres erreurs, comme celles du disque.
pub(super) fn unless_serious(error: io::Error) -> io::Result<io::Error> {
    if is_unsupported(&error) || error.kind() == io::ErrorKind::PermissionDenied {
        return Ok(error);
    }
    Err(error)
}

/// Synchronise un fichier fermé par la crate `tar`, qui ne rend pas le fichier ouvert.
///
/// `permissions` sont ses droits. S'ils empêchent de l'ouvrir, seul le droit qui manque
/// est ajouté, puis ils sont remis avant de synchroniser. Les listes d'accès (ACL) ne
/// sont pas modifiées.
fn sync_file(path: &Path, permissions: Permissions) -> io::Result<()> {
    let flush = |file: &File| {
        #[cfg(test)]
        faults::check(Point::File, path)?;
        file.sync_all()
    };
    if can_open(&permissions) {
        return patiently(|| flush(&open_file(path)?));
    }
    allow_access(path, permissions.clone())?;
    let mut opened = None;
    let result = patiently(|| {
        opened = Some(open_file(path)?);
        Ok(())
    });
    // Remis même après un échec, qui prime sur celui-ci.
    let restored = match &opened {
        Some(file) => file.set_permissions(permissions),
        None => fs::set_permissions(path, permissions),
    };
    result.and(restored)?;
    opened.as_ref().map_or(Ok(()), flush)
}

/// Windows ne synchronise qu'un fichier ouvert en écriture.
fn open_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(cfg!(unix))
        .write(cfg!(windows))
        .open(path)
}

#[cfg(windows)]
fn can_open(permissions: &Permissions) -> bool {
    !permissions.readonly()
}

#[cfg(unix)]
fn can_open(permissions: &Permissions) -> bool {
    use std::os::unix::fs::PermissionsExt;
    permissions.mode() & 0o400 != 0
}

#[cfg(windows)]
// Sous Windows, retire seulement l'attribut « lecture seule ».
#[allow(clippy::permissions_set_readonly_false)]
fn allow_access(path: &Path, mut permissions: Permissions) -> io::Result<()> {
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
}

/// Donne la lecture au propriétaire, et à personne d'autre.
#[cfg(unix)]
fn allow_access(path: &Path, mut permissions: Permissions) -> io::Result<()> {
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
