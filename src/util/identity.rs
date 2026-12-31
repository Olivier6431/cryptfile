//! Identité d'un fichier, indépendante de son nom.
//!
//! Un chemin peut désigner un autre fichier d'un instant à l'autre. Le volume et le
//! numéro du fichier, eux, ne changent pas tant qu'il reste ouvert.

use std::fs::File;
use std::io;
use std::path::Path;

/// Volume et numéro d'un fichier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Identity {
    volume: u64,
    index: u64,
}

/// Ce que le système dit d'un fichier.
pub(crate) struct Facts {
    pub(crate) identity: Identity,
    /// Nombre de noms du fichier (liens physiques).
    pub(crate) links: u64,
    pub(crate) len: u64,
}

#[cfg(windows)]
pub(crate) fn of_file(file: &File) -> io::Result<Facts> {
    let info = winapi_util::file::information(file)?;
    Ok(Facts {
        identity: Identity {
            volume: info.volume_serial_number(),
            index: info.file_index(),
        },
        links: info.number_of_links(),
        len: info.file_size(),
    })
}

/// Décrit ce que `path` désigne directement : un lien n'est pas suivi.
#[cfg(windows)]
pub(crate) fn of_path(path: &Path) -> io::Result<Facts> {
    use std::os::windows::fs::OpenOptionsExt;

    /// Ouvre aussi les dossiers.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// Ouvre le lien lui-même, pas sa cible.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    // Aucun droit demandé : possible même si le fichier est verrouillé.
    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    of_file(&file)
}

#[cfg(unix)]
pub(crate) fn of_file(file: &File) -> io::Result<Facts> {
    Ok(from_metadata(&file.metadata()?))
}

/// Décrit ce que `path` désigne directement : un lien n'est pas suivi.
#[cfg(unix)]
pub(crate) fn of_path(path: &Path) -> io::Result<Facts> {
    Ok(from_metadata(&std::fs::symlink_metadata(path)?))
}

#[cfg(unix)]
fn from_metadata(metadata: &std::fs::Metadata) -> Facts {
    use std::os::unix::fs::MetadataExt;
    Facts {
        identity: Identity {
            volume: metadata.dev(),
            index: metadata.ino(),
        },
        links: metadata.nlink(),
        len: metadata.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn identity_follows_the_file_and_not_its_name() {
        let tmp = tempfile::TempDir::new().unwrap();
        let [a, b, c] = ["a", "b", "c"].map(|n| tmp.path().join(n));
        fs::write(&a, b"un").unwrap();
        fs::write(&b, b"deux").unwrap();
        let file = File::open(&a).unwrap();
        let first = of_file(&file).unwrap();
        assert_eq!((first.links, first.len), (1, 2));
        assert_eq!(first.identity, of_path(&a).unwrap().identity);
        assert_ne!(first.identity, of_path(&b).unwrap().identity);

        fs::rename(&a, &c).unwrap();
        fs::rename(&b, &a).unwrap();
        assert_ne!(first.identity, of_path(&a).unwrap().identity);
        assert_eq!(first.identity, of_path(&c).unwrap().identity);

        fs::hard_link(&c, &b).unwrap();
        assert_eq!(of_file(&file).unwrap().links, 2);
        assert!(of_path(&tmp.path().join("absent")).is_err());
    }
}
