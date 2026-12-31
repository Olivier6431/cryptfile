//! Fichier que le système efface lui-même s'il n'est pas publié.
//!
//! - **Windows** : ouvert avec `FILE_FLAG_DELETE_ON_CLOSE`. Il a un nom temporaire, que
//!   le système retire à la fermeture, même si le programme est tué.
//! - **Linux** : ouvert avec `O_TMPFILE`. Il n'a aucun nom.
//!
//! Publier le fichier lui donne un nom définitif par un lien physique. Un système de
//! fichiers sans liens physiques (FAT, exFAT) et macOS gardent un fichier ordinaire.
//! Sous Windows, une coupure de courant peut quand même laisser le nom temporaire.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use super::{patiently, temporary_path};

/// Vrai si un fichier de ce genre peut être créé, puis publié, à côté de `output`.
///
/// Essayé pour de vrai, sur un fichier vide : le système ne le dit pas autrement.
pub(super) fn is_supported(output: &Path) -> bool {
    let (temp, link) = (temporary_path(output), temporary_path(output));
    let published = create(&temp).and_then(|file| publish(&file, &temp, &link));
    // Fermé ici : sous Windows, un fichier encore ouvert ne se supprime pas.
    published.is_ok() && patiently(|| fs::remove_file(&link)).is_ok()
}

#[cfg(windows)]
pub(super) fn create(temp: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// Le système supprime le fichier à la fermeture du dernier handle.
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(temp)
}

/// Donne à `file` le nom `output`, s'il est libre. Seul le nom temporaire disparaît à
/// la fermeture.
#[cfg(windows)]
pub(super) fn publish(_file: &File, temp: &Path, output: &Path) -> io::Result<()> {
    fs::hard_link(temp, output)
}

#[cfg(target_os = "linux")]
pub(super) fn create(temp: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let folder = temp.parent().filter(|p| !p.as_os_str().is_empty());
    let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR;
    let file = rustix::fs::open(folder.unwrap_or(Path::new(".")), flags, mode)?;
    Ok(file.into())
}

#[cfg(target_os = "linux")]
pub(super) fn publish(file: &File, _temp: &Path, output: &Path) -> io::Result<()> {
    use rustix::fs::{AtFlags, CWD};
    use std::os::fd::AsRawFd;
    // Seul moyen de nommer un tel fichier sans privilège (voir `open(2)`).
    let source = format!("/proc/self/fd/{}", file.as_raw_fd());
    rustix::fs::linkat(CWD, source, CWD, output, AtFlags::SYMLINK_FOLLOW)?;
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn create(_temp: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn publish(_file: &File, _temp: &Path, _output: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
