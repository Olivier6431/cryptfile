//! Arrêt inattendu de l'opération, et fermeture de la fenêtre pendant celle-ci.

use super::*;
use crate::worker::Update;

/// Une application dont le test joue lui-même le rôle du thread.
fn running(names: &[&str]) -> (App, mpsc::Sender<Update>) {
    let (sender, updates) = mpsc::channel();
    let app = App {
        selection: chosen(names),
        password: Zeroizing::new("secret".into()),
        password_confirm: Zeroizing::new("secret".into()),
        worker: Some(Worker::new(updates)),
        ..Default::default()
    };
    (app, sender)
}

fn send(sender: &mpsc::Sender<Update>, result: Result<String, String>) {
    for item in outcome(vec![result]).items {
        sender.send(Update::Item(item)).unwrap();
    }
}

/// Appelle `logic` comme eframe. Retourne les commandes envoyées à la fenêtre.
fn tick(app: &mut App, close_requested: bool) -> Vec<egui::ViewportCommand> {
    let mut input = egui::RawInput::default();
    if close_requested {
        let window = input.viewports.get_mut(&egui::ViewportId::ROOT).unwrap();
        window.events.push(egui::ViewportEvent::Close);
    }
    let mut frame = eframe::Frame::_new_kittest();
    let output = egui::Context::default().run_logic(&input, |ctx| {
        eframe::App::logic(app, ctx, &mut frame);
    });
    let mut commands = output.viewport_commands;
    commands.remove(&egui::ViewportId::ROOT).unwrap_or_default()
}

#[test]
fn empty_channel_means_still_running() {
    let (mut app, sender) = running(&["a", "b"]);
    tick(&mut app, false);
    send(&sender, Ok("a".into()));
    tick(&mut app, false);
    assert!(app.worker.is_some() && app.report.is_none());

    // Le dernier message et la fermeture du canal arrivent ensemble.
    send(&sender, Ok("b".into()));
    sender.send(Update::Finished).unwrap();
    drop(sender);
    tick(&mut app, false);
    assert!(app.worker.is_none());
    assert_eq!(app.report.unwrap().done, ["a", "b"]);
}

#[test]
fn unexpected_stop_frees_the_window_and_is_never_a_success() {
    let (mut app, sender) = running(&["a", "b", "c"]);
    send(&sender, Ok("a".into()));
    drop(sender);
    tick(&mut app, false);

    assert!(app.worker.is_none(), "interface bloquée");
    let report = app.report.clone().unwrap();
    assert!(!report.is_success());
    // Ce qui est terminé reste connu, et le reste reste choisi.
    assert_eq!((report.done.len(), report.skipped), (1, 1));
    assert!(report.failed[0].contains("arrêtée de manière inattendue"));
    assert!(report.failed[0].contains("Vérifiez vos fichiers"));
    assert_eq!(paths(&app), ["b", "c"].map(Path::new));
    assert!(app.password.is_empty() && app.password_confirm.is_empty());
    show_frame(&mut app, &[]);

    // Une nouvelle opération est possible.
    app.password = Zeroizing::new("secret".into());
    assert_eq!(launch_and_wait(&mut app).failed.len(), 2);
}

/// Un seul élément, déjà réussi, puis un arrêt : pas de succès complet pour autant.
#[test]
fn stop_after_the_last_item_is_still_reported() {
    let (mut app, sender) = running(&["a"]);
    send(&sender, Ok("a".into()));
    drop(sender);
    tick(&mut app, false);
    let report = app.report.unwrap();
    assert!(!report.is_success(), "{:?}", report.done);
    assert!(report.failed[0].contains("inattendue"));
}

#[test]
fn panic_in_the_thread_is_reported() {
    let (mut app, sender) = running(&["a"]);
    let thread = std::thread::spawn(move || {
        let _sender = sender;
        panic!("panique simulée");
    });
    assert!(thread.join().is_err());
    tick(&mut app, false);
    assert!(app.worker.is_none());
    assert!(app.report.unwrap().failed[0].contains("inattendue"));
}

#[test]
fn idle_window_closes_normally() {
    assert!(tick(&mut App::default(), true).is_empty());
}

#[test]
fn closing_waits_for_the_end_of_the_operation() {
    use egui::ViewportCommand::{CancelClose, Close, Focus};
    let cancelled = || {
        Err(Failure {
            message: "Annulé".into(),
            harmless: true,
        })
    };
    let failed = || {
        Err(Failure {
            message: "Suppression incomplète".into(),
            harmless: false,
        })
    };
    for (result, last) in [
        (Ok("a".into()), Close),
        (cancelled(), Close),
        // Un échec doit être lu avant de fermer.
        (failed(), Focus),
    ] {
        let (mut app, sender) = running(&["a", "b"]);
        assert_eq!(tick(&mut app, true), [CancelClose]);
        let worker = app.worker.as_ref().unwrap();
        assert!(worker.cancel.is_requested() && app.closing);
        show_frame(&mut app, &[]);
        // L'interface reste active tant que le thread travaille.
        assert!(tick(&mut app, false).is_empty());
        assert_eq!(tick(&mut app, true), [CancelClose]);

        let item = Item {
            result,
            repaired: Vec::new(),
            heavy: Vec::new(),
        };
        sender.send(Update::Item(item)).unwrap();
        sender.send(Update::Finished).unwrap();
        assert_eq!(tick(&mut app, false), [last]);
        assert!(app.worker.is_none() && !app.closing);
    }

    let (mut app, sender) = running(&["a"]);
    tick(&mut app, true);
    drop(sender);
    assert_eq!(tick(&mut app, false), [Focus]);
}

/// Avec une vraie opération : rien d'incomplet ne reste après la fermeture.
#[test]
fn closing_during_an_encryption_leaves_nothing_incomplete() {
    let tmp = tempfile::TempDir::new().unwrap();
    let file = tmp.path().join("a");
    std::fs::write(&file, vec![7u8; 3 << 20]).unwrap();
    let mut app = App::default();
    app.select(vec![file.clone()]);
    app.password = Zeroizing::new("secret".into());
    app.launch_worker();
    assert_eq!(tick(&mut app, true), [egui::ViewportCommand::CancelClose]);
    let mut last = Vec::new();
    while app.worker.is_some() {
        last = tick(&mut app, false);
        std::thread::yield_now();
    }
    assert_eq!(last, [egui::ViewportCommand::Close]);
    assert_eq!(std::fs::read(&file).unwrap(), vec![7u8; 3 << 20]);
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
}

#[test]
fn remains_of_an_interrupted_operation_are_shown_and_kept() {
    let tmp = tempfile::TempDir::new().unwrap();
    let remains = tmp.path().join(".cryptfile-0123456789abcdef.tmp");
    std::fs::write(&remains, b"clair").unwrap();
    let mut app = App::default();
    app.select(vec![tmp.path().join("a"), tmp.path().join("b")]);
    assert_eq!(app.interrupted, std::slice::from_ref(&remains));
    show_frame(&mut app, &[]);
    assert_eq!(std::fs::read(remains).unwrap(), b"clair");
}
