//! Tests de l'état et de l'affichage, sans fenêtre.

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
    for (fixture, needs_keyfile) in [("v2_standard.crypt", false), ("v2_keyfiles.crypt", true)] {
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
