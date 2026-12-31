//! État de l'application et boucle d'affichage.

use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use eframe::egui;
use indicatif::ProgressBar;
use zeroize::{Zeroize, Zeroizing};

use cryptfile::format::header::Flags;
use cryptfile::pipeline::decrypt::read_flags;
use cryptfile::pipeline::output::is_encrypted;

use crate::options::Options;

#[derive(Default, PartialEq, Clone, Copy)]
pub(super) enum Action {
    #[default]
    Encrypt,
    Decrypt,
    Shred,
}

pub(super) struct Worker {
    pub(super) pb: Arc<ProgressBar>,
    pub(super) rx: mpsc::Receiver<Result<String, String>>,
}

pub(super) struct App {
    /// Fichier ou dossier à traiter.
    pub(super) file: Option<PathBuf>,
    /// Options lues dans son en-tête, s'il est chiffré et reconnaissable.
    pub(super) source_flags: Option<Flags>,
    pub(super) action: Action,

    // Authentification
    // Zeroizing : effacés à la fermeture. Limite connue : egui (TextEdit,
    // presse-papiers) garde ses propres copies, hors de notre contrôle.
    pub(super) password: Zeroizing<String>,
    pub(super) password_confirm: Zeroizing<String>,
    pub(super) show_password: bool,

    pub(super) options: Options,
    pub(super) keyfile_error: Option<String>,

    // Générateur de mot de passe
    pub(super) gen_len: usize,
    pub(super) gen_symbols: bool,
    pub(super) generated_password: Option<Zeroizing<String>>,

    /// Fenêtre de confirmation affichée avant une suppression.
    pub(super) confirming: bool,

    // Worker en cours + dernier résultat
    pub(super) worker: Option<Worker>,
    pub(super) status: Option<Result<String, String>>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            file: None,
            source_flags: None,
            action: Action::default(),
            password: Zeroizing::default(),
            password_confirm: Zeroizing::default(),
            show_password: false,
            options: Options::default(),
            keyfile_error: None,
            gen_len: 20,
            gen_symbols: true,
            generated_password: None,
            confirming: false,
            worker: None,
            status: None,
        }
    }
}

impl eframe::App for App {
    /// Interroge le worker, même quand la fenêtre est cachée.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(w) = &self.worker {
            if let Ok(result) = w.rx.try_recv() {
                self.worker = None;
                self.finish(result);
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

        // Fichier ou dossier glissé-déposé. À ne pas déplacer dans `logic` :
        // fenêtre cachée, les anciens événements y seraient relus en boucle.
        let dropped = ctx.input(|i| {
            let file = i.raw.dropped_files.first();
            file.map(|f| f.path().to_path_buf())
        });
        if let Some(path) = dropped
            && self.worker.is_none()
        {
            self.select(path);
        }

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(10.0);
                ui.heading("🔐  cryptfile");
                ui.separator();
                ui.add_space(10.0);
                match (self.file.clone(), self.status.clone()) {
                    (None, _) => self.ui_start(ui),
                    (_, Some(Ok(message))) => self.ui_done(ui, &message),
                    (Some(path), _) => self.ui_form(ui, &path),
                }
            });
        });

        self.ui_confirmation(ctx);
    }

    /// Choisit le fichier ou le dossier à traiter.
    pub(super) fn select(&mut self, path: PathBuf) {
        self.reset();
        self.source_flags = read_flags(&path);
        if is_encrypted(&path) || self.source_flags.is_some() {
            self.action = Action::Decrypt;
        }
        self.file = Some(path);
    }

    /// Revient au premier écran. Aucun choix ne passe d'un fichier au suivant.
    pub(super) fn reset(&mut self) {
        // Les mots de passe sont effacés à la libération des anciennes valeurs.
        *self = Self::default();
    }

    /// Enregistre le résultat d'une opération.
    fn finish(&mut self, result: Result<String, String>) {
        if result.is_ok() {
            // Le mot de passe généré reste affiché s'il a servi : l'utilisateur
            // ne l'a peut-être pas encore noté.
            if self.generated_password.as_ref() != Some(&self.password) {
                self.generated_password = None;
            }
            self.password.zeroize();
            self.password_confirm.zeroize();
        }
        self.status = Some(result);
    }
}

#[cfg(test)]
mod tests;
