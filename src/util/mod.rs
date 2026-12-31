mod cancel;
pub mod secure_delete;

pub use cancel::{Cancel, Cancelled, Leftover, is_cancelled};
pub use secure_delete::{
    OVERWRITE_PASSES, remove_empty_tree, secure_delete, secure_delete_with_progress,
};

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use rand::RngCore;

/// Convertit une taille en `u64`, sans perte sur toutes les plateformes de Rust.
#[must_use]
pub fn to_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Taille des écritures de [`write_random`].
const RANDOM_CHUNK: usize = 64 * 1024; // 64 KiB

/// Écrit `len` octets aléatoires. `written` reçoit la taille de chaque écriture.
pub(crate) fn write_random(
    output: &mut impl Write,
    len: u64,
    written: impl Fn(u64),
) -> io::Result<()> {
    let mut buf = vec![0u8; RANDOM_CHUNK];
    let mut remaining = len;
    while remaining > 0 {
        // Sans effet, sauf sur le dernier morceau.
        buf.truncate(usize::try_from(remaining).unwrap_or(usize::MAX));
        rand::rngs::OsRng.fill_bytes(&mut buf);
        output.write_all(&buf)?;
        let size = to_u64(buf.len());
        remaining = remaining.saturating_sub(size);
        written(size);
    }
    Ok(())
}

/// Force l'écriture des données d'un fichier sur le support physique (`fsync`).
///
/// Rouvre le chemin **en écriture** et appelle `sync_all` : garantit qu'après
/// un retour réussi, le contenu survivra à une coupure de courant. Le handle
/// doit être ouvert en écriture car sous Windows `FlushFileBuffers` refuse un
/// handle en lecture seule (`ERROR_ACCESS_DENIED`).
///
/// Best-effort : une erreur d'ouverture (fichier absent) est ignorée, la
/// donnée ayant déjà été écrite via les buffers applicatifs.
///
/// # Errors
///
/// Échoue si le fichier ne peut pas être ouvert en écriture ou synchronisé.
pub fn fsync_path(path: &Path) -> std::io::Result<()> {
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => f.sync_all(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Synchronise `path` sur le disque, ou tous les fichiers qu'il contient.
///
/// À appeler avant de supprimer le fichier chiffré d'où `path` est issu.
///
/// # Errors
///
/// Échoue si un élément est illisible ou ne peut pas être synchronisé.
pub fn fsync_tree(path: &Path) -> std::io::Result<()> {
    for entry in walkdir::WalkDir::new(path) {
        let entry = entry?;
        if entry.file_type().is_file() {
            match fsync_path(entry.path()) {
                // Fichier en lecture seule : Windows refuse de le synchroniser.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
                other => other?,
            }
        }
    }
    Ok(())
}

/// Liste les fichiers de `dir` et de ses sous-dossiers.
///
/// # Errors
///
/// Échoue si un élément est illisible : l'ignorer ferait croire que tout le
/// dossier a été traité.
pub fn list_files(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in walkdir::WalkDir::new(dir) {
        let entry = entry.with_context(|| format!("Parcours de : {}", dir.display()))?;
        if entry.file_type().is_file() {
            files.push(entry.into_path());
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_random_writes_the_exact_length() {
        for len in [0, 1, RANDOM_CHUNK, RANDOM_CHUNK + 1, 3 * RANDOM_CHUNK] {
            let mut output = Vec::new();
            let reported = std::cell::Cell::new(0);
            write_random(&mut output, to_u64(len), |n| {
                reported.set(reported.get() + n);
            })
            .unwrap();
            assert_eq!((output.len(), reported.get()), (len, to_u64(len)));
            // Chaque morceau est tiré à nouveau.
            if let Some((first, rest)) = output.split_first_chunk::<RANDOM_CHUNK>() {
                assert!(!rest.starts_with(&first[..32]) || rest.is_empty());
            }
        }
    }

    #[test]
    fn list_files_reports_errors_instead_of_skipping() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("sous")).unwrap();
        std::fs::write(tmp.path().join("sous").join("a"), b"a").unwrap();
        let files = list_files(tmp.path()).unwrap();
        assert_eq!(files, [tmp.path().join("sous").join("a")]);
        assert!(list_files(&tmp.path().join("absent")).is_err());
    }
}
