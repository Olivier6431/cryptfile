//! Création sûre des fichiers de sortie.
//!
//! Une sortie est toujours écrite dans un fichier temporaire voisin, puis
//! publiée sous son nom une fois complète et synchronisée. Un échec ne laisse donc ni fichier partiel, ni
//! ancien fichier détruit.

mod durable;
mod interrupted;
mod pending;
mod publication;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

pub(super) use durable::sync_existing;
pub use interrupted::interrupted_outputs;
#[cfg(test)]
pub(super) use pending::{CREATED, OVERWRITTEN};
pub(super) use pending::{Contents, PendingDir, PendingOutput};
pub use publication::PublicationError;

/// Vrai si `path` porte l'extension `.crypt`.
#[must_use]
pub fn is_encrypted(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "crypt")
}

/// `file.txt` → `file.txt.crypt`
#[must_use]
pub fn encrypted_path(input: &Path) -> PathBuf {
    let mut path = input.as_os_str().to_owned();
    path.push(".crypt");
    path.into()
}

/// `file.txt` → `file.txt.bin`, qui ne révèle pas l'usage de cryptfile.
#[must_use]
pub fn neutral_path(input: &Path) -> PathBuf {
    let mut path = input.as_os_str().to_owned();
    path.push(".bin");
    path.into()
}

/// `file.txt.crypt` → `file.txt`  |  `other` → `other.dec`
///
/// `file.txt.bin`, le nom donné par [`neutral_path`], redevient `file.txt`.
#[must_use]
pub fn decrypted_path(input: &Path) -> PathBuf {
    let is_neutral = input.extension().is_some_and(|e| e == "bin")
        && input.with_extension("").extension().is_some();
    let known = is_encrypted(input) || is_neutral;
    input.with_extension(if known { "" } else { "dec" })
}

/// Sortie libre pour `path`, en le numérotant si besoin : `nom (1).ext`, etc.
///
/// Le nom peut être pris juste après : l'écriture doit encore le refuser.
pub fn available_path(path: &Path, to_output: impl Fn(&Path) -> PathBuf) -> PathBuf {
    let stem = path.file_stem().unwrap_or_default();
    let mut output = to_output(path);
    let mut number = 0u64;
    while ensure_available(&output, false).is_err() {
        number = number.saturating_add(1);
        let mut name = stem.to_owned();
        name.push(format!(" ({number})"));
        if let Some(extension) = path.extension() {
            name.push(".");
            name.push(extension);
        }
        output = to_output(&path.with_file_name(name));
    }
    output
}

/// Refuse une sortie qui désigne le même fichier que l'entrée.
///
/// Le refus vaut même avec l'écrasement autorisé : la source serait perdue.
///
/// # Errors
///
/// Échoue si les deux chemins désignent le même fichier.
pub fn ensure_distinct(input: &Path, output: &Path) -> Result<()> {
    if let (Ok(a), Ok(b)) = (fs::canonicalize(input), fs::canonicalize(output)) {
        anyhow::ensure!(
            a != b,
            "L'entrée et la sortie désignent le même fichier : {}",
            input.display()
        );
    }
    Ok(())
}

/// Refuse une sortie déjà présente, sauf si `overwrite` est vrai.
///
/// # Errors
///
/// Échoue si `output` existe et que `overwrite` est faux.
pub fn ensure_available(output: &Path, overwrite: bool) -> Result<()> {
    // `symlink_metadata` détecte aussi un lien symbolique cassé.
    if !overwrite && fs::symlink_metadata(output).is_ok() {
        return Err(already_exists(output));
    }
    Ok(())
}

/// Variante pour l'extraction d'un dossier : un dossier vide est accepté.
pub(super) fn ensure_dir_available(output: &Path, overwrite: bool) -> Result<()> {
    let is_empty_dir = fs::read_dir(output).is_ok_and(|mut entries| entries.next().is_none());
    ensure_available(output, overwrite || is_empty_dir)
}

fn already_exists(output: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "La sortie existe déjà : {}. Déplacez-la ou renommez-la.",
        output.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn distinct_detects_other_spelling_of_same_path() {
        let tmp = TempDir::new().unwrap();
        let a = tmp.path().join("a");
        fs::write(&a, b"x").unwrap();
        assert!(ensure_distinct(&a, &tmp.path().join(".").join("a")).is_err());
        assert!(ensure_distinct(&a, &tmp.path().join("b")).is_ok());
    }

    #[test]
    fn available_path_skips_every_existing_name() {
        let tmp = TempDir::new().unwrap();
        for (name, expected) in [
            (
                "a.txt",
                ["a.txt.crypt", "a (1).txt.crypt", "a (2).txt.crypt"],
            ),
            ("d", ["d.crypt", "d (1).crypt", "d (2).crypt"]),
        ] {
            for free in expected {
                let path = available_path(&tmp.path().join(name), encrypted_path);
                assert_eq!(path, tmp.path().join(free));
                fs::write(path, b"x").unwrap();
            }
        }
    }

    #[test]
    fn default_paths_follow_the_extension() {
        assert_eq!(
            encrypted_path(Path::new("d/a.txt")),
            Path::new("d/a.txt.crypt")
        );
        assert_eq!(
            decrypted_path(Path::new("d/a.txt.crypt")),
            Path::new("d/a.txt")
        );
        assert_eq!(decrypted_path(Path::new("d.x/a.crypt")), Path::new("d.x/a"));
        assert_eq!(
            decrypted_path(Path::new("donnees.bin")),
            Path::new("donnees.dec")
        );
        assert_eq!(
            decrypted_path(&neutral_path(Path::new("a.txt"))),
            Path::new("a.txt")
        );
        assert!(!is_encrypted(Path::new("a.txt")));
    }
}
