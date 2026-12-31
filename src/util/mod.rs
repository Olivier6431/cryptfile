pub mod progress;
pub mod secure_delete;

pub use secure_delete::{
    OVERWRITE_PASSES, crypto_shred, crypto_shred_with_progress, secure_delete,
    secure_delete_with_progress,
};

use std::path::Path;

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
