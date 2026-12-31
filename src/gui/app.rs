//! État de l'application et boucle d'affichage.

use std::path::PathBuf;

use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use crate::generator::Generator;
use crate::heavy::Heavy;
use crate::options::Options;
use crate::selection::Selection;
use crate::widgets::name;
use crate::worker::{Outcome, Worker};

#[derive(Default, PartialEq, Clone, Copy)]
pub(super) enum Action {
    #[default]
    Encrypt,
    Decrypt,
    /// Contrôle des fichiers chiffrés, sans rien écrire.
    Check,
    Shred,
}

/// Messages à afficher après une opération.
#[derive(Default, Clone)]
pub(super) struct Report {
    pub(super) done: Vec<String>,
    /// Messages de `done` qui signalent quand même un fichier abîmé.
    pub(super) damaged: Vec<String>,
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

#[derive(Default)]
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
    /// Fichiers refusés, car trop coûteux à ouvrir.
    pub(super) heavy: Heavy,

    pub(super) generator: Generator,

    /// Fenêtre de confirmation affichée avant une suppression.
    pub(super) confirming: bool,

    // Worker en cours + dernier résultat
    pub(super) worker: Option<Worker>,
    /// La fenêtre se fermera à la fin de l'opération.
    pub(super) closing: bool,
    /// Restes possibles d'une opération interrompue, près des éléments choisis.
    pub(super) interrupted: Vec<PathBuf>,
    pub(super) report: Option<Report>,
}

impl eframe::App for App {
    /// Appelé même quand la fenêtre est cachée.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.follow_worker(ctx);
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
        self.heavy = Heavy::default();
        // La confirmation affichée ne portait pas sur ces éléments.
        self.confirming = false;
        self.interrupted = self.selection.interrupted_outputs();
    }

    /// Revient au premier écran. Aucun choix ne passe d'une opération à la suivante.
    pub(super) fn reset(&mut self) {
        // Les mots de passe sont effacés à la libération des anciennes valeurs.
        *self = Self::default();
    }

    /// Enregistre les résultats. Les éléments en échec ou non traités
    /// restent choisis.
    pub(super) fn finish(&mut self, outcome: Outcome) {
        let items = outcome.items;
        let mut report = Report {
            skipped: self.selection.len().saturating_sub(items.len()),
            ..Default::default()
        };
        let alone = self.selection.len() == 1;
        let mut results = Vec::with_capacity(items.len());
        let mut heavy = Vec::new();
        for (path, item) in self.selection.paths().zip(items) {
            results.push(item.result.as_ref().map(|_| ()).map_err(|_| ()));
            let damaged = self.action == Action::Check && !item.repaired.is_empty();
            report.repaired.extend(item.repaired);
            heavy.extend(item.heavy);
            match item.result {
                Ok(message) => {
                    if damaged {
                        report.damaged.push(message.clone());
                    }
                    report.done.push(message);
                }
                Err(failure) if alone => report.failed.push(failure.message),
                Err(failure) => {
                    let message = format!("{} : {}", name(path), failure.message);
                    report.failed.push(message);
                }
            }
        }
        if report.is_success() {
            // Le mot de passe généré reste affiché s'il a servi : l'utilisateur
            // ne l'a peut-être pas encore noté.
            if self.generator.password.as_ref() != Some(&self.password) {
                self.generator.password = None;
            }
            self.password.zeroize();
            self.password_confirm.zeroize();
        } else {
            self.selection.keep_failed(&results);
        }
        self.heavy.add(heavy);
        self.heavy.keep_only(&self.selection);
        self.interrupted = self.selection.interrupted_outputs();
        self.report = Some(report);
    }
}

#[cfg(test)]
mod tests;
