//! Opérations lancées en arrière-plan.

mod job;

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use indicatif::ProgressBar;

use cryptfile::crypto::cost::HeavyKdf;
use cryptfile::pipeline::output::{available_path, decrypted_path, encrypted_path, neutral_path};
use cryptfile::util::Cancel;

use crate::app::{Action, App, Outcome, Worker};
use crate::options::Options;
use job::{HeavyFiles, Job};

impl App {
    /// Lance l'opération choisie, sauf si une autre est déjà en cours : deux calculs
    /// d'Argon2id à la fois doubleraient la mémoire utilisée.
    pub(super) fn launch_worker(&mut self) {
        if self.worker.is_some() {
            return;
        }
        let paths: Vec<PathBuf> = self.selection.paths().map(Path::to_path_buf).collect();
        if paths.is_empty() {
            return;
        }
        let cancel = Cancel::default();
        let mut job = Job {
            path: PathBuf::new(),
            cancel: cancel.clone(),
            repaired: RefCell::default(),
            action: self.action,
            password: self.password.clone(),
            options: self.options.clone(),
        };

        let pb = Arc::new(ProgressBar::hidden());
        pb.set_length(1);
        let current = Arc::new(AtomicUsize::new(0));
        let (pb2, current2) = (Arc::clone(&pb), Arc::clone(&current));

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut results = Vec::with_capacity(paths.len());
            let mut heavy = false;
            // Un échec n'empêche pas de traiter les éléments suivants.
            for (i, path) in paths.into_iter().enumerate() {
                if job.cancel.is_requested() {
                    break;
                }
                current2.store(i, Ordering::Relaxed);
                pb2.set_position(0);
                job.path = path;
                results.push(job.run(&pb2).map_err(|e| {
                    heavy |= e.is::<HeavyKdf>() || e.is::<HeavyFiles>();
                    Job::message(&e)
                }));
            }
            let _ = tx.send(Outcome {
                results,
                repaired: job.repaired.take(),
                heavy,
            });
        });

        self.worker = Some(Worker {
            pb,
            current,
            cancel,
            rx,
        });
        self.report = None;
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
