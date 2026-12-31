//! Création sûre des fichiers de sortie.
//!
//! Une sortie est toujours écrite dans un fichier temporaire voisin, puis
//! renommée une fois complète. Un échec ne laisse donc ni fichier partiel, ni
//! ancien fichier détruit.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rand::RngCore;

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

/// Fichier temporaire, supprimé à la libération s'il n'a pas été validé.
pub(super) struct PendingOutput {
    temp: PathBuf,
}

#[cfg(test)]
thread_local! {
    /// Nombre de fichiers temporaires créés par ce thread.
    pub(super) static CREATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl PendingOutput {
    /// Crée un fichier temporaire au nom aléatoire dans le dossier de `output`.
    pub(super) fn create(output: &Path) -> Result<(Self, File)> {
        let mut bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let name = format!(".cryptfile-{:016x}.tmp", u64::from_le_bytes(bytes));
        let temp = output.with_file_name(name);
        let file = File::create_new(&temp)
            .with_context(|| format!("Création du fichier temporaire : {}", temp.display()))?;
        #[cfg(test)]
        CREATED.set(CREATED.get() + 1);
        Ok((Self { temp }, file))
    }

    pub(super) fn path(&self) -> &Path {
        &self.temp
    }

    /// Donne au fichier son nom définitif. Son contenu doit déjà être synchronisé
    /// et son handle fermé.
    pub(super) fn persist(self, output: &Path, overwrite: bool) -> Result<()> {
        if !overwrite {
            // Réserve le nom de façon atomique : un fichier apparu pendant le
            // traitement n'est jamais écrasé.
            File::create_new(output).map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => already_exists(output),
                _ => anyhow::Error::new(e).context(format!("Création de : {}", output.display())),
            })?;
        }
        if let Err(e) = fs::rename(&self.temp, output) {
            if !overwrite {
                let _ = fs::remove_file(output); // Notre réservation, vide.
            }
            return Err(e).with_context(|| format!("Création de : {}", output.display()));
        }
        sync_parent(output);
        Ok(())
    }
}

impl Drop for PendingOutput {
    fn drop(&mut self) {
        // Sans effet après `persist` : le fichier a changé de nom.
        let _ = fs::remove_file(&self.temp);
    }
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
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn count(dir: &TempDir) -> usize {
        fs::read_dir(dir.path()).unwrap().count()
    }

    #[test]
    fn persist_never_replaces_a_file_that_appeared_meanwhile() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("out");
        let (pending, file) = PendingOutput::create(&out).unwrap();
        drop(file);
        fs::write(&out, b"apparu entre-temps").unwrap();
        assert!(pending.persist(&out, false).is_err());
        assert_eq!(fs::read(&out).unwrap(), b"apparu entre-temps");
        assert_eq!(count(&tmp), 1); // Temporaire nettoyé.
    }

    #[test]
    fn dropped_output_leaves_nothing() {
        let tmp = TempDir::new().unwrap();
        drop(PendingOutput::create(&tmp.path().join("out")).unwrap());
        assert_eq!(count(&tmp), 0);
    }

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
