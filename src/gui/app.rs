//! État de l'application et boucle d'affichage.

use std::path::PathBuf;
use std::sync::{Arc, mpsc};

use eframe::egui;
use indicatif::ProgressBar;
use zeroize::{Zeroize, Zeroizing};

use cryptfile::pipeline::output::is_encrypted;

use crate::keyfiles::KeyfileDrop;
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
    // Fichier déposé
    pub(super) file: Option<PathBuf>,
    pub(super) action: Action,

    // Authentification
    // Zeroizing : effacés à la fermeture. Limite connue : egui (TextEdit,
    // presse-papiers) garde ses propres copies, hors de notre contrôle.
    pub(super) password: Zeroizing<String>,
    pub(super) password_confirm: Zeroizing<String>,
    pub(super) show_password: bool,

    pub(super) options: Options,
    /// Le prochain élément déposé concerne les keyfiles.
    pub(super) keyfile_drop: Option<KeyfileDrop>,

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
            action: Action::default(),
            password: Zeroizing::default(),
            password_confirm: Zeroizing::default(),
            show_password: false,
            options: Options::default(),
            keyfile_drop: None,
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
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            let files = i.raw.dropped_files.iter();
            files.map(|f| f.path().to_path_buf()).collect()
        });
        if let Some(drop) = self.keyfile_drop
            && !dropped.is_empty()
        {
            self.drop_keyfiles(drop, dropped);
        } else if let Some(path) = dropped.into_iter().next() {
            self.select(path);
        }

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

    /// Choisit le fichier ou le dossier à traiter.
    fn select(&mut self, path: PathBuf) {
        self.action = if is_encrypted(&path) {
            Action::Decrypt
        } else {
            Action::Encrypt
        };
        self.file = Some(path);
        self.status = None;
        // Ces choix ne valent que pour le fichier précédent.
        self.confirming = false;
        self.options.shred_after = false;
        self.options.keyfiles.clear();
        // zeroize() écrase le contenu avant de vider (contrairement à clear(),
        // qui laisse les bytes dans le buffer).
        self.password.zeroize();
        self.password_confirm.zeroize();
        self.generated_password = None;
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
            let secret = Zeroizing::new("secret".to_string());
            let mut app = App {
                password: secret.clone(),
                password_confirm: secret.clone(),
                generated_password: Some(secret),
                options: Options {
                    shred_after: true,
                    keyfiles: vec!["cle".into()],
                    ..Default::default()
                },
                confirming: true,
                ..Default::default()
            };
            show_frame(&mut app, Some(name));
            assert_eq!(app.action == Action::Encrypt, is_encrypt);
            assert_eq!(app.file.as_deref(), Some(Path::new(name)));
            assert!(app.password.is_empty() && app.password_confirm.is_empty());
            assert!(app.generated_password.is_none());
            assert!(!app.options.shred_after && !app.confirming);
            assert!(app.options.keyfiles.is_empty());
        }
    }

    #[test]
    fn dropped_keyfiles_do_not_replace_the_file() {
        let mut app = App {
            file: Some("a.txt".into()),
            password: Zeroizing::new("secret".into()),
            keyfile_drop: Some(KeyfileDrop::Add),
            ..Default::default()
        };
        show_frame(&mut app, Some("cle"));
        assert_eq!(app.file.as_deref(), Some(Path::new("a.txt")));
        assert_eq!(app.options.keyfiles, [Path::new("cle")]);
        assert_eq!(*app.password, "secret");
        assert!(app.keyfile_drop.is_none());
    }

    #[test]
    fn every_action_is_displayed_without_losing_the_password() {
        for action in [Action::Encrypt, Action::Decrypt, Action::Shred] {
            let mut app = App {
                file: Some("a.txt".into()),
                action,
                password: Zeroizing::new("secret".into()),
                ..Default::default()
            };
            show_frame(&mut app, None);
            assert_eq!(*app.password, "secret");
        }
    }
}
