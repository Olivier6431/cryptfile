//! Tests de l'état et de l'affichage, sans fenêtre.

mod advanced;
mod check;
mod consent;
mod layout;
mod screen;
mod stop;

use std::path::Path;
use std::sync::{Arc, mpsc};

use super::*;
use crate::worker::{Failure, Item};
use cryptfile::pipeline::CAN_DELETE_VERIFIED;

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

fn chosen(names: &[&str]) -> Selection {
    let mut selection = Selection::default();
    selection.add(names.iter().map(PathBuf::from).collect());
    selection
}

/// Fin d'opération, avec un résultat par élément traité.
fn outcome(results: Vec<Result<String, String>>) -> Outcome {
    let item = |result: Result<String, String>| Item {
        result: result.map_err(|message| Failure {
            message,
            harmless: false,
        }),
        repaired: Vec::new(),
        heavy: Vec::new(),
    };
    Outcome {
        items: results.into_iter().map(item).collect(),
    }
}

fn paths(app: &App) -> Vec<&Path> {
    app.selection.paths().collect()
}

/// Lance l'opération et attend sa fin, comme le fait la fenêtre.
fn launch_and_wait(app: &mut App) -> Report {
    app.launch_worker();
    while app.worker.is_some() {
        app.follow_worker(&egui::Context::default());
        std::thread::yield_now();
    }
    app.report.clone().unwrap()
}

/// Affiche une image de l'interface, sans fenêtre.
fn show_frame(app: &mut App, dropped: &[&str]) {
    let mut input = egui::RawInput::default();
    for &name in dropped {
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
            generator: Generator {
                password: Some(secret),
                ..Default::default()
            },
            options: Options {
                shred_after: true,
                keyfiles: vec!["cle".into()],
                ..Default::default()
            },
            confirming: true,
            ..Default::default()
        };
        show_frame(&mut app, &[name]);
        assert_eq!(app.action == Action::Encrypt, is_encrypt);
        assert_eq!(paths(&app), [Path::new(name)]);
        assert!(app.password.is_empty() && app.password_confirm.is_empty());
        assert!(app.generator.password.is_none());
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
        app.select(vec![renamed]);
        assert!(app.action == Action::Decrypt);
        assert_eq!(app.selection.needs_keyfile(), needs_keyfile);

        app.password.push('x');
        assert_eq!(app.missing().is_some(), needs_keyfile);
        app.options.keyfiles.push("cle".into());
        assert!(app.missing().is_none());
    }
}

#[test]
fn dropping_a_file_during_an_operation_changes_nothing() {
    let (_sender, updates) = mpsc::channel();
    let mut app = App {
        selection: chosen(&["a.txt"]),
        worker: Some(Worker::new(updates)),
        ..Default::default()
    };
    show_frame(&mut app, &["b.txt"]);
    assert_eq!(paths(&app), [Path::new("a.txt")]);
    assert!(app.worker.is_some());
}

#[test]
fn generated_password_stays_visible_only_if_it_was_used() {
    for (used, kept) in [("genere", true), ("autre", false)] {
        let mut app = App {
            selection: chosen(&["a.txt"]),
            password: Zeroizing::new(used.into()),
            generator: Generator {
                password: Some(Zeroizing::new("genere".into())),
                ..Default::default()
            },
            ..Default::default()
        };
        app.finish(outcome(vec![Ok("Chiffré".into())]));
        show_frame(&mut app, &[]);
        assert!(app.password.is_empty());
        assert_eq!(app.generator.password.is_some(), kept);
    }
}

#[test]
fn every_action_is_displayed_without_losing_the_password() {
    for action in [Action::Encrypt, Action::Decrypt, Action::Shred] {
        let mut app = App {
            selection: chosen(&["a.txt"]),
            action,
            password: Zeroizing::new("secret".into()),
            ..Default::default()
        };
        show_frame(&mut app, &[]);
        assert_eq!(*app.password, "secret");
    }
}

#[test]
fn every_dropped_file_is_kept_and_later_drops_are_added() {
    let mut app = App::default();
    show_frame(&mut app, &["a.txt", "b.txt", "a.txt"]);
    assert_eq!(paths(&app), [Path::new("a.txt"), Path::new("b.txt")]);

    app.password.push('x');
    app.confirming = true;
    show_frame(&mut app, &["c.txt"]);
    assert_eq!(app.selection.len(), 3);
    assert_eq!(*app.password, "x");
    // La confirmation ne portait pas sur le nouveau fichier.
    assert!(!app.confirming);

    // Une fois tout réussi, un dépôt commence une nouvelle liste.
    app.finish(outcome(vec![
        Ok("a".into()),
        Ok("b".into()),
        Ok("c".into()),
    ]));
    show_frame(&mut app, &["d.txt"]);
    assert_eq!(paths(&app), [Path::new("d.txt")]);
}

#[test]
fn mixed_or_nested_choices_cannot_be_encrypted() {
    let tmp = tempfile::TempDir::new().unwrap();
    let file = tmp.path().join("a.txt");
    let dir = tmp.path().to_path_buf();
    for choice in [vec![file.clone(), "b.crypt".into()], vec![dir, file]] {
        let mut app = App::default();
        app.select(choice);
        app.password.push('x');
        app.password_confirm.push('x');
        assert!(app.action == Action::Encrypt);
        assert!(app.missing().is_some());
        app.selection = chosen(&["a.txt"]);
        assert!(app.missing().is_none());
    }
}

#[test]
fn one_failure_does_not_stop_the_others_and_can_be_retried() {
    let tmp = tempfile::TempDir::new().unwrap();
    let [a, b, c] = ["a.txt", "b.txt", "c.txt"].map(|n| tmp.path().join(n));
    std::fs::write(&a, b"premier").unwrap();
    std::fs::write(&c, b"dernier").unwrap();
    let mut app = App::default();
    app.select(vec![a.clone(), b.clone(), c.clone()]);
    app.password.push_str("motdepasse");
    app.options.shred_after = CAN_DELETE_VERIFIED;

    // `b` n'existe pas : seul son traitement échoue.
    let report = launch_and_wait(&mut app);
    assert_eq!((report.done.len(), report.failed.len()), (2, 1));
    assert!(report.failed[0].starts_with("b.txt : "));
    assert_eq!([a.exists(), c.exists()], [!CAN_DELETE_VERIFIED; 2]);
    assert_eq!(paths(&app), [b.as_path()]);
    assert_eq!(*app.password, "motdepasse");
    show_frame(&mut app, &[]);

    std::fs::write(&b, b"milieu").unwrap();
    assert!(launch_and_wait(&mut app).failed.is_empty());
    assert!(app.password.is_empty());

    // Tout se rouvre en une seule fois.
    let encrypted = [&a, &b, &c].map(|p| cryptfile::pipeline::output::encrypted_path(p));
    app.select(encrypted.to_vec());
    assert!(app.action == Action::Decrypt);
    app.password.push_str("motdepasse");
    assert_eq!(launch_and_wait(&mut app).done.len(), 3);
    show_frame(&mut app, &[]);
    for (path, content) in [(a, "premier"), (b, "milieu"), (c, "dernier")] {
        assert_eq!(std::fs::read_to_string(path).unwrap(), content);
    }
}

#[test]
fn elements_not_processed_after_a_cancellation_stay_selected() {
    let mut app = App {
        selection: chosen(&["a", "b", "c", "d"]),
        password: Zeroizing::new("secret".into()),
        ..Default::default()
    };
    app.finish(outcome(vec![Ok("a".into()), Err("Annulé".into())]));
    assert_eq!(app.report.as_ref().unwrap().skipped, 2);
    assert_eq!(paths(&app), ["b", "c", "d"].map(Path::new));
    assert_eq!(*app.password, "secret");
    show_frame(&mut app, &[]);
}
