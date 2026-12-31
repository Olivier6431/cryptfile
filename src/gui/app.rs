//! État de l'application et boucle d'affichage.

use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, mpsc};

use eframe::egui;
use indicatif::ProgressBar;
use zeroize::{Zeroize, Zeroizing};

use cryptfile::util::Cancel;

use crate::options::Options;
use crate::selection::Selection;
use crate::widgets::name;

#[derive(Default, PartialEq, Clone, Copy)]
pub(super) enum Action {
    #[default]
    Encrypt,
    Decrypt,
    Shred,
}

pub(super) struct Worker {
    pub(super) pb: Arc<ProgressBar>,
    /// Rang de l'élément en cours, à partir de 0.
    pub(super) current: Arc<AtomicUsize>,
    pub(super) cancel: Cancel,
    pub(super) rx: mpsc::Receiver<Outcome>,
}

/// Ce que l'opération a donné.
#[derive(Default)]
pub(super) struct Outcome {
    /// Un résultat par élément traité, dans l'ordre du choix. Il en manque si
    /// l'utilisateur a annulé.
    pub(super) results: Vec<Result<String, String>>,
    /// Fichiers chiffrés abîmés, mais déchiffrés sans perte.
    pub(super) repaired: Vec<String>,
    /// Un fichier a été refusé, car trop coûteux à ouvrir.
    pub(super) heavy: bool,
}

/// Messages à afficher après une opération.
#[derive(Default, Clone)]
pub(super) struct Report {
    pub(super) done: Vec<String>,
    pub(super) failed: Vec<String>,
    /// Fichiers chiffrés abîmés, mais déchiffrés sans perte.
    pub(super) repaired: Vec<String>,
    /// Éléments non traités, après une annulation.
    pub(super) skipped: usize,
}

impl Report {
    pub(super) fn is_success(&self) -> bool {
        self.failed.is_empty() && self.skipped == 0
    }
}

pub(super) struct App {
    /// Fichiers et dossiers à traiter.
    pub(super) selection: Selection,
    pub(super) action: Action,

    // Authentification
    // Zeroizing : effacés à la fermeture. Limite connue : egui (TextEdit,
    // presse-papiers) garde ses propres copies, hors de notre contrôle.
    pub(super) password: Zeroizing<String>,
    pub(super) password_confirm: Zeroizing<String>,
    pub(super) show_password: bool,

    pub(super) options: Options,
    pub(super) keyfile_error: Option<String>,
    /// Un des fichiers choisis a été refusé, car trop coûteux à ouvrir.
    pub(super) heavy: bool,

    // Générateur de mot de passe
    pub(super) gen_len: usize,
    pub(super) gen_symbols: bool,
    pub(super) generated_password: Option<Zeroizing<String>>,

    /// Fenêtre de confirmation affichée avant une suppression.
    pub(super) confirming: bool,

    // Worker en cours + dernier résultat
    pub(super) worker: Option<Worker>,
    pub(super) report: Option<Report>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            selection: Selection::default(),
            action: Action::default(),
            password: Zeroizing::default(),
            password_confirm: Zeroizing::default(),
            show_password: false,
            options: Options::default(),
            keyfile_error: None,
            heavy: false,
            gen_len: 20,
            gen_symbols: true,
            generated_password: None,
            confirming: false,
            worker: None,
            report: None,
        }
    }
}

impl eframe::App for App {
    /// Interroge le worker, même quand la fenêtre est cachée.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(w) = &self.worker {
            if let Ok(outcome) = w.rx.try_recv() {
                self.worker = None;
                self.finish(outcome);
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
    }
}

impl App {
    fn show(&mut self, ui: &mut egui::Ui) {
        let ctx = &ui.ctx().clone();

        // Fichiers et dossiers glissés-déposés. À ne pas déplacer dans `logic` :
        // fenêtre cachée, les anciens événements y seraient relus en boucle.
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            let files = i.raw.dropped_files.iter();
            files.map(|f| f.path().to_path_buf()).collect()
        });
        if !dropped.is_empty() && self.worker.is_none() {
            self.select(dropped);
        }

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(10.0);
                ui.heading("🔐  cryptfile");
                ui.separator();
                ui.add_space(10.0);
                match self.report.clone() {
                    Some(report) if report.is_success() => self.ui_done(ui, &report),
                    _ if self.selection.is_empty() => self.ui_start(ui),
                    report => self.ui_form(ui, &report.unwrap_or_default()),
                }
            });
        });

        self.ui_confirmation(ctx);
    }

    /// Ajoute des éléments à traiter.
    ///
    /// Après une opération entièrement réussie, commence une nouvelle liste.
    pub(super) fn select(&mut self, paths: Vec<PathBuf>) {
        if self.report.as_ref().is_some_and(Report::is_success) {
            self.reset();
        }
        let is_new = self.selection.is_empty();
        if is_new {
            self.reset();
        }
        self.selection.add(paths);
        if is_new && !self.selection.is_empty() && self.selection.all_encrypted() {
            self.action = Action::Decrypt;
        }
        self.report = None;
        // L'accord donné ne portait pas sur ces éléments.
        self.heavy = false;
        self.options.allow_heavy = false;
        // La confirmation affichée ne portait pas sur ces éléments.
        self.confirming = false;
    }

    /// Revient au premier écran. Aucun choix ne passe d'une opération à la suivante.
    pub(super) fn reset(&mut self) {
        // Les mots de passe sont effacés à la libération des anciennes valeurs.
        *self = Self::default();
    }

    /// Enregistre les résultats. Les éléments en échec ou non traités
    /// restent choisis.
    fn finish(&mut self, outcome: Outcome) {
        let Outcome {
            results,
            repaired,
            heavy,
        } = outcome;
        self.heavy |= heavy;
        let mut report = Report {
            skipped: self.selection.len() - results.len(),
            repaired,
            ..Default::default()
        };
        let alone = self.selection.len() == 1;
        for (path, result) in self.selection.paths().zip(&results) {
            match result {
                Ok(message) => report.done.push(message.clone()),
                Err(message) if alone => report.failed.push(message.clone()),
                Err(message) => report.failed.push(format!("{} : {message}", name(path))),
            }
        }
        if report.is_success() {
            // Le mot de passe généré reste affiché s'il a servi : l'utilisateur
            // ne l'a peut-être pas encore noté.
            if self.generated_password.as_ref() != Some(&self.password) {
                self.generated_password = None;
            }
            self.password.zeroize();
            self.password_confirm.zeroize();
        } else {
            self.selection.keep_failed(&results);
        }
        self.report = Some(report);
    }
}

#[cfg(test)]
mod tests;
