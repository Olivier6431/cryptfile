mod cancel;
pub mod secure_delete;

pub use cancel::{Cancel, Cancelled, Leftover, is_cancelled};
pub use secure_delete::{
    OVERWRITE_PASSES, remove_empty_tree, secure_delete, secure_delete_with_progress,
};

use std::path::{Path, PathBuf};

use anyhow::Context;

/// Force l'écriture des données d'un fichier sur le support physique (`fsync`).
///
/// Rouvre le chemin **en écriture** et appelle `sync_all` : garantit qu'après
/// un retour réussi, le contenu survivra à une coupure de courant. Le handle
/// doit être ouvert en écriture car sous Windows `FlushFileBuffers` refuse un
/// handle en lecture seule (`ERROR_ACCESS_DENIED`).
///
/// Best-effort : une erreur d'ouverture (fichier absent) est ignorée, la
/// donnée ayant déjà été écrite via les buffers applicatifs.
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
    fn list_files_reports_errors_instead_of_skipping() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("sous")).unwrap();
        std::fs::write(tmp.path().join("sous").join("a"), b"a").unwrap();
        let files = list_files(tmp.path()).unwrap();
        assert_eq!(files, [tmp.path().join("sous").join("a")]);
        assert!(list_files(&tmp.path().join("absent")).is_err());
    }
}
