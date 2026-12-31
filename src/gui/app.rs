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
    fn encrypted_file_is_recognized_and_its_keyfile_requested() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let tmp = tempfile::TempDir::new().unwrap();
        for (fixture, needs_keyfile) in [("v2_standard.crypt", false), ("v2_keyfiles.crypt", true)]
        {
            // Reconnu à son contenu, même renommé.
            let renamed = tmp.path().join("photo.jpg");
            std::fs::copy(fixtures.join(fixture), &renamed).unwrap();
            let mut app = App::default();
            app.select(renamed);
            assert!(app.action == Action::Decrypt);
            assert_eq!(app.needs_keyfile(), needs_keyfile);

            app.password.push('x');
            assert_eq!(app.missing().is_some(), needs_keyfile);
            app.options.keyfiles.push("cle".into());
            assert!(app.missing().is_none());
        }
    }

    #[test]
    fn dropping_a_file_during_an_operation_changes_nothing() {
        let (_tx, rx) = mpsc::channel();
        let mut app = App {
            file: Some("a.txt".into()),
            worker: Some(Worker {
                pb: Arc::new(ProgressBar::hidden()),
                rx,
            }),
            ..Default::default()
        };
        show_frame(&mut app, Some("b.txt"));
        assert_eq!(app.file.as_deref(), Some(Path::new("a.txt")));
        assert!(app.worker.is_some());
    }

    #[test]
    fn generated_password_stays_visible_only_if_it_was_used() {
        for (used, kept) in [("genere", true), ("autre", false)] {
            let mut app = App {
                file: Some("a.txt".into()),
                password: Zeroizing::new(used.into()),
                generated_password: Some(Zeroizing::new("genere".into())),
                ..Default::default()
            };
            app.finish(Ok("Chiffré".into()));
            show_frame(&mut app, None);
            assert!(app.password.is_empty());
            assert_eq!(app.generated_password.is_some(), kept);
        }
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
