//! Opérations lancées en arrière-plan.

mod job;
mod state;

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use indicatif::ProgressBar;

use cryptfile::pipeline::output::{available_path, decrypted_path, encrypted_path, neutral_path};
use cryptfile::util::Cancel;

use crate::app::{Action, App};
use crate::options::Options;
use job::Job;
#[cfg(test)]
pub(crate) use state::Failure;
pub(crate) use state::{Item, Outcome, Update, Worker};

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
        // L'accord vaut pour ce lancement, et pas pour le suivant.
        let accepted = self.heavy.take_consent();
        let cancel = Cancel::default();
        let job = Job {
            path: PathBuf::new(),
            cancel: cancel.clone(),
            repaired: RefCell::default(),
            accepted,
            refused: RefCell::default(),
            action: self.action,
            password: self.password.clone(),
            options: self.options.clone(),
        };

        let pb = Arc::new(ProgressBar::hidden());
        pb.set_length(1);
        let current = Arc::new(AtomicUsize::new(0));
        let (tx, updates) = mpsc::channel();
        let (pb2, current2) = (Arc::clone(&pb), Arc::clone(&current));
        self.report = None;
        let started = thread::Builder::new()
            .name("operation".into())
            .spawn(move || run_all(job, paths, &pb2, &current2, &tx));
        // En cas d'échec, `updates` est déjà fermé : l'arrêt est signalé comme tel.
        drop(started);
        self.worker = Some(Worker {
            pb,
            current,
            cancel,
            updates,
            items: Vec::new(),
        });
    }
}

/// Traite chaque élément et envoie son résultat dès qu'il est connu.
fn run_all(
    mut job: Job,
    paths: Vec<PathBuf>,
    pb: &ProgressBar,
    current: &AtomicUsize,
    updates: &mpsc::Sender<Update>,
) {
    // Un échec n'empêche pas de traiter les éléments suivants.
    for (i, path) in paths.into_iter().enumerate() {
        if job.cancel.is_requested() {
            break;
        }
        current.store(i, Ordering::Relaxed);
        pb.set_position(0);
        job.path = path;
        let result = job.run(pb).map_err(|e| Job::failure(&e));
        // Sans destinataire, la fenêtre n'existe plus.
        let _ = updates.send(Update::Item(Item {
            result,
            repaired: job.repaired.take(),
            heavy: job.refused.take(),
        }));
    }
    // Le mot de passe est effacé avant d'annoncer la fin.
    drop(job);
    let _ = updates.send(Update::Finished);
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
        Action::Check | Action::Shred => None,
    }
}

#[cfg(test)]
mod tests;
