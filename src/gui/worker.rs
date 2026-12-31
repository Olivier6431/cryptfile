//! Opérations lancées en arrière-plan.

mod job;

use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;

use indicatif::ProgressBar;

use cryptfile::pipeline::output::{available_path, decrypted_path, encrypted_path, neutral_path};

use crate::app::{Action, App, Worker};
use crate::options::Options;
use job::Job;

impl App {
    pub(super) fn launch_worker(&mut self) {
        let Some(path) = self.file.clone() else {
            return;
        };
        let job = Job {
            path,
            action: self.action,
            password: self.password.clone(),
            options: self.options.clone(),
        };

        let pb = Arc::new(ProgressBar::hidden());
        pb.set_length(1);
        let pb2 = Arc::clone(&pb);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = job.run(&pb2);
            let _ = tx.send(result.map_err(|e| format!("{e:#}")));
        });

        self.worker = Some(Worker { pb, rx });
        self.status = None;
    }
}

/// Fichier ou dossier qui sera créé, sous un nom libre.
///
/// `None` si les fichiers d'un dossier sont traités un par un, sur place.
pub(super) fn planned_output(path: &Path, action: Action, options: &Options) -> Option<PathBuf> {
    let is_dir = path.is_dir();
    match action {
        Action::Encrypt if is_dir && options.per_file => None,
        Action::Encrypt if options.deniable => Some(available_path(path, neutral_path)),
        Action::Encrypt => Some(available_path(path, encrypted_path)),
        Action::Decrypt if is_dir => None,
        Action::Decrypt => Some(available_path(&decrypted_path(path), Path::to_path_buf)),
        Action::Shred => None,
    }
}

#[cfg(test)]
mod tests;
