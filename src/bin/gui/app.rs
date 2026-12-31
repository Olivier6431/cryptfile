//! État de l'application et boucle d'affichage.

use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use eframe::egui;
use indicatif::ProgressBar;
use zeroize::Zeroize;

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
    // Fichier déposé
    pub(super) file: Option<PathBuf>,
    pub(super) action: Action,

    // Authentification
    pub(super) password: String,
    pub(super) password_confirm: String,
    pub(super) show_password: bool,

    // Options de chiffrement
    pub(super) compress: bool,
    pub(super) reed_solomon: bool,
    pub(super) paranoid: bool,
    pub(super) shred_after: bool,

    // Options de suppression
    pub(super) crypto_shred: bool,

    // Générateur de mot de passe
    pub(super) gen_len: usize,
    pub(super) gen_symbols: bool,
    pub(super) generated_password: Option<String>,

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
            action: Action::default(),
            password: String::new(),
            password_confirm: String::new(),
            show_password: false,
            compress: false,
            reed_solomon: false,
            paranoid: false,
            shred_after: false,
            crypto_shred: false,
            gen_len: 20,
            gen_symbols: true,
            generated_password: None,
            confirming: false,
            worker: None,
            status: None,
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Efface les mots de passe de la mémoire à la fermeture. Limite connue :
        // les widgets egui (TextEdit, presse-papier) peuvent conserver leurs
        // propres copies internes, hors de notre contrôle.
        self.password.zeroize();
        self.password_confirm.zeroize();
        if let Some(ref mut pwd) = self.generated_password {
            pwd.zeroize();
        }
    }
}

impl eframe::App for App {
    /// Interroge le worker, même quand la fenêtre est cachée.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(w) = &self.worker {
            if let Ok(result) = w.rx.try_recv() {
                self.status = Some(result);
                self.worker = None;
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
        ctx.input(|i| {
            if let Some(dropped) = i.raw.dropped_files.first() {
                let path = dropped.path();
                let is_crypt = path.to_string_lossy().ends_with(".crypt");
                self.action = if is_crypt {
                    Action::Decrypt
                } else {
                    Action::Encrypt
                };
                self.file = Some(path.to_path_buf());
                self.status = None;
                // Ces choix ne valent que pour le fichier précédent.
                self.confirming = false;
                self.shred_after = false;
                // zeroize() écrase le contenu avant de vider (contrairement
                // à clear(), qui laisse les bytes dans le buffer).
                self.password.zeroize();
                self.password_confirm.zeroize();
                if let Some(ref mut pwd) = self.generated_password {
                    pwd.zeroize();
                }
                self.generated_password = None;
            }
        });

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(10.0);
                ui.heading("🔐  cryptfile");
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(12.0);

                self.ui_drop_zone(ui, ctx);
                ui.add_space(14.0);

                if self.file.is_some() {
                    self.ui_controls(ui, ctx);
                }
            });
        });

        self.ui_confirmation(ctx);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[derive(Debug)]
    struct FakeFile(PathBuf);

    impl egui::DroppedFile for FakeFile {
        fn path(&self) -> &Path {
            &self.0
        }

        fn bytes(&self) -> Result<Vec<u8>, String> {
            Ok(Vec::new())
        }
    }

    /// Affiche une image de l'interface, sans fenêtre.
    fn show_frame(app: &mut App, dropped: Option<&str>) {
        let mut input = egui::RawInput::default();
        if let Some(name) = dropped {
            input.dropped_files.push(Arc::new(FakeFile(name.into())));
        }
        egui::Context::default()
            .run_ui(input, |ui| app.show(ui))
            .drop_without_applying_deltas();
    }

    #[test]
    fn dropping_a_file_selects_the_action_and_clears_passwords() {
        for (name, is_encrypt) in [("a.txt", true), ("a.txt.crypt", false)] {
            let mut app = App::default();
            app.password = "secret".into();
            app.password_confirm = "secret".into();
            app.generated_password = Some("secret".into());
            app.shred_after = true;
            app.confirming = true;
            show_frame(&mut app, Some(name));
            assert_eq!(app.action == Action::Encrypt, is_encrypt);
            assert_eq!(app.file.as_deref(), Some(Path::new(name)));
            assert!(app.password.is_empty() && app.password_confirm.is_empty());
            assert!(app.generated_password.is_none());
            assert!(!app.shred_after && !app.confirming);
        }
    }

    #[test]
    fn every_action_is_displayed_without_losing_the_password() {
        for action in [Action::Encrypt, Action::Decrypt, Action::Shred] {
            let mut app = App::default();
            app.file = Some("a.txt".into());
            app.action = action;
            app.password = "secret".into();
            show_frame(&mut app, None);
            assert_eq!(app.password, "secret");
        }
    }
}
