//! Restes d'une opération interrompue brutalement.

use std::path::{Path, PathBuf};

use super::pending::{PREFIX, SUFFIX};

/// Fichiers et dossiers temporaires présents dans `folder`.
///
/// Le nom ne prouve rien : ils peuvent appartenir à un autre cryptfile encore ouvert,
/// ou à l'utilisateur. Ne les supprime jamais sans lui demander. Un dossier illisible
/// donne une liste vide.
#[must_use]
pub fn interrupted_outputs(folder: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_temporary_name))
        // Un lien n'est jamais créé par cryptfile.
        .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_symlink()))
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

fn is_temporary_name(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .and_then(|rest| rest.strip_suffix(SUFFIX))
        .is_some_and(|number| {
            number.len() == 16
                && number
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::output::PendingDir;

    #[test]
    fn only_exact_temporary_names_are_reported_and_nothing_is_deleted() {
        let tmp = tempfile::TempDir::new().unwrap();
        let expected = tmp.path().join(".cryptfile-0123456789abcdef.tmp");
        std::fs::write(&expected, b"clair").unwrap();
        for other in [
            ".cryptfile-0123456789abcde.tmp",
            ".cryptfile-ABCDEF0123456789.tmp",
            ".cryptfile-notes-perso.tmp",
            "cryptfile-0123456789abcdef.tmp",
            ".cryptfile-0123456789abcdef.tmp.txt",
        ] {
            std::fs::write(tmp.path().join(other), b"x").unwrap();
        }
        assert_eq!(interrupted_outputs(tmp.path()), [expected]);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 6);
        assert!(interrupted_outputs(&tmp.path().join("absent")).is_empty());

        // Les noms réellement utilisés sont reconnus.
        let sub = tmp.path().join("sous");
        std::fs::create_dir(&sub).unwrap();
        let pending = PendingDir::create(&sub.join("d")).unwrap();
        assert_eq!(interrupted_outputs(&sub), [pending.path()]);
    }
}
