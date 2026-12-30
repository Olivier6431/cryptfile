//! Suppression des sorties incomplètes en cas d'erreur.

use std::fs;
use std::path::PathBuf;

/// Supprime les fichiers trackés à la libération, sauf si `commit()` a été appelé.
pub(super) struct CleanupGuard {
    paths: Vec<PathBuf>,
    committed: bool,
}

impl CleanupGuard {
    pub(super) fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths, committed: false }
    }

    pub(super) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if !self.committed {
            for p in &self.paths {
                if !p.as_os_str().is_empty() {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }
}
