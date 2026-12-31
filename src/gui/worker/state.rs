//! Suivi de l'opération en cours, jusqu'à sa fin normale ou non.

use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, mpsc};

use eframe::egui;
use indicatif::ProgressBar;
use zeroize::Zeroize;

use cryptfile::crypto::cost::HeavyFile;
use cryptfile::util::Cancel;

use crate::app::App;

/// Affiché si le thread s'arrête sans rendre de résultat.
const STOPPED: &str = "L'opération s'est arrêtée de manière inattendue. Vérifiez vos \
                       fichiers avant de recommencer.";

/// Message du thread de travail.
pub(crate) enum Update {
    /// Un élément est traité, avec succès ou non.
    Item(Item),
    /// Tout est traité, ou l'utilisateur a annulé. Sans ce message, l'arrêt du thread
    /// n'est pas normal.
    Finished,
}

/// Ce que le traitement d'un élément a donné.
pub(crate) struct Item {
    pub(crate) result: Result<String, Failure>,
    /// Fichiers chiffrés abîmés, mais déchiffrés sans perte.
    pub(crate) repaired: Vec<String>,
    /// Fichiers refusés, car trop coûteux à ouvrir.
    pub(crate) heavy: Vec<(PathBuf, HeavyFile)>,
}

/// Échec d'un élément.
#[derive(Debug, Clone)]
pub(crate) struct Failure {
    pub(crate) message: String,
    /// Simple annulation : rien n'a été modifié.
    pub(crate) harmless: bool,
}

impl Item {
    fn stopped() -> Self {
        Self {
            result: Err(Failure {
                message: STOPPED.into(),
                harmless: false,
            }),
            repaired: Vec::new(),
            heavy: Vec::new(),
        }
    }
}

/// Fin d'une opération.
#[derive(Default)]
pub(crate) struct Outcome {
    /// Un résultat par élément traité, dans l'ordre du choix. Il en manque si
    /// l'opération s'est arrêtée avant la fin.
    pub(crate) items: Vec<Item>,
}

impl Outcome {
    /// Vrai si l'utilisateur doit lire un message avant de fermer la fenêtre.
    fn needs_attention(&self) -> bool {
        self.items.iter().any(|item| {
            let failed = item.result.as_ref().is_err_and(|e| !e.harmless);
            failed || !item.repaired.is_empty()
        })
    }
}

pub(crate) struct Worker {
    pub(crate) pb: Arc<ProgressBar>,
    /// Rang de l'élément en cours, à partir de 0.
    pub(crate) current: Arc<AtomicUsize>,
    pub(crate) cancel: Cancel,
    pub(in crate::worker) updates: mpsc::Receiver<Update>,
    /// Résultats déjà reçus : ils restent connus si le thread s'arrête.
    pub(in crate::worker) items: Vec<Item>,
}

enum Progress {
    Running,
    Finished,
    /// Le thread a disparu sans prévenir.
    Stopped,
}

impl Worker {
    #[cfg(test)]
    pub(crate) fn new(updates: mpsc::Receiver<Update>) -> Self {
        Self {
            pb: Arc::new(ProgressBar::hidden()),
            current: Arc::default(),
            cancel: Cancel::default(),
            updates,
            items: Vec::new(),
        }
    }

    /// Attend le résultat du premier élément.
    #[cfg(test)]
    pub(crate) fn first_result(&self) -> Result<String, Failure> {
        match self.updates.recv() {
            Ok(Update::Item(item)) => item.result,
            _ => panic!("aucun résultat"),
        }
    }

    /// Lit les messages arrivés, sans attendre.
    fn poll(&mut self) -> Progress {
        loop {
            match self.updates.try_recv() {
                Ok(Update::Item(item)) => self.items.push(item),
                Ok(Update::Finished) => return Progress::Finished,
                Err(mpsc::TryRecvError::Empty) => return Progress::Running,
                Err(mpsc::TryRecvError::Disconnected) => return Progress::Stopped,
            }
        }
    }
}

impl App {
    /// Suit l'opération en cours, et retarde la fermeture de la fenêtre jusqu'à sa fin.
    pub(crate) fn follow_worker(&mut self, ctx: &egui::Context) {
        let Some(worker) = &mut self.worker else {
            return;
        };
        if ctx.input(|i| i.viewport().close_requested()) {
            // Fermer maintenant laisserait un résultat incomplet sur le disque.
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            worker.cancel.request();
            self.closing = true;
        }

        let progress = worker.poll();
        if matches!(progress, Progress::Running) {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
            return;
        }
        let mut items = std::mem::take(&mut worker.items);
        self.worker = None;
        if matches!(progress, Progress::Stopped) {
            // Même si tout semblait fini, la fin n'est pas confirmée.
            items.truncate(self.selection.len().saturating_sub(1));
            items.push(Item::stopped());
            // La copie du thread a été effacée à son arrêt.
            self.password.zeroize();
            self.password_confirm.zeroize();
        }
        let outcome = Outcome { items };
        if std::mem::take(&mut self.closing) {
            // Un échec doit être lu : la fenêtre reste alors ouverte.
            ctx.send_viewport_cmd(if outcome.needs_attention() {
                egui::ViewportCommand::Focus
            } else {
                egui::ViewportCommand::Close
            });
        }
        self.finish(outcome);
    }
}
