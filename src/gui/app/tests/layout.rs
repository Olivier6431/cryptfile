//! Le bouton principal reste visible, quels que soient l'écran et les options.

use egui::accesskit::{Action as Request, ActionRequest, TreeId};

use super::screen::Screen;
use super::*;
use crate::window::{MIN_SIZE, SIZE};

/// Hauteur prise par la barre des tâches et les bords de la fenêtre, en points.
const SYSTEM_BARS: f32 = 88.0;

/// Écrans à gérer : largeur et hauteur en pixels, mise à l'échelle de Windows.
const DISPLAYS: [(f32, f32, f32); 6] = [
    (1366.0, 768.0, 1.0),
    (1366.0, 768.0, 1.25),
    (1366.0, 768.0, 1.5),
    (1920.0, 1080.0, 1.0),
    (1920.0, 1080.0, 1.25),
    (1920.0, 1080.0, 1.5),
];

/// Place du contenu de la fenêtre sur cet écran, en points.
fn content((width, height, scale): (f32, f32, f32)) -> egui::Vec2 {
    let free = egui::vec2(width / scale, height / scale - SYSTEM_BARS);
    SIZE.min(free)
}

fn report() -> Report {
    Report {
        failed: (0..12).map(|i| format!("{i}.txt : accès refusé")).collect(),
        done: vec!["Chiffré : z.txt.crypt".into()],
        repaired: vec!["y.crypt".into()],
        skipped: 2,
        ..Default::default()
    }
}

/// Chiffrement avec tous les avertissements possibles en même temps.
fn crowded_encryption(dir: &std::path::Path) -> App {
    let mut app = App {
        selection: chosen(&["a.txt", "b.txt", "c.txt", "d.txt", "deja.crypt"]),
        options: Options {
            deniable: true,
            reed_solomon: true,
            ..Default::default()
        },
        interrupted: vec!["reste".into()],
        report: Some(report()),
        ..Default::default()
    };
    app.selection.add(vec![dir.to_path_buf()]);
    app
}

fn open(app: &mut App, screen: &mut Screen, section: &str) {
    request(app, screen, section, Request::Expand);
}

fn request(app: &mut App, screen: &mut Screen, target: &str, action: Request) {
    let (target_node, _) = *screen.find(target).unwrap();
    let request = ActionRequest {
        action,
        target_tree: TreeId::ROOT,
        target_node,
        data: None,
    };
    screen.show(app, vec![egui::Event::AccessKitActionRequest(request)]);
    for _ in 0..3 {
        screen.show(app, Vec::new());
    }
}

fn tab_to(app: &mut App, screen: &mut Screen, target: &str) {
    for _ in 0..40 {
        screen.press(app, egui::Key::Tab);
        if screen.focused().is_some_and(|(name, _)| name == target) {
            return;
        }
    }
    panic!("{target} jamais atteint");
}

fn assert_visible(screen: &Screen, text: &str, context: &str) {
    let (_, node) = screen.find(text).unwrap();
    assert!(
        screen.is_visible(node),
        "{text} {context} : {:?}",
        node.bounds()
    );
}

#[test]
fn the_main_button_stays_visible_on_every_display() {
    let tmp = tempfile::TempDir::new().unwrap();
    for display in DISPLAYS {
        let mut app = crowded_encryption(tmp.path());
        let mut screen = Screen::sized(&mut app, content(display));
        open(&mut app, &mut screen, "interrompue");
        open(&mut app, &mut screen, "Options avancées");
        let context = format!("{display:?}");
        assert!(screen.find("peut trahir").is_some(), "{context}");
        assert_visible(&screen, "  Chiffrer  ", &context);
        // La raison pour laquelle le bouton est grisé aussi.
        assert_visible(&screen, "déjà chiffrés", &context);
    }
}

#[test]
fn the_cancel_button_stays_visible_on_every_display() {
    let tmp = tempfile::TempDir::new().unwrap();
    for display in DISPLAYS {
        let mut app = crowded_encryption(tmp.path());
        let mut screen = Screen::sized(&mut app, content(display));
        open(&mut app, &mut screen, "Options avancées");
        let (_sender, updates) = mpsc::channel();
        app.worker = Some(Worker::new(updates));
        screen.show(&mut app, Vec::new());
        screen.show(&mut app, Vec::new());
        assert_visible(&screen, "  Annuler  ", &format!("{display:?}"));
    }
}

#[test]
fn the_keyboard_reaches_everything_in_reading_order() {
    for display in DISPLAYS {
        let mut app = App {
            selection: chosen(&["a.txt"]),
            password: Zeroizing::new("secret".into()),
            password_confirm: Zeroizing::new("secret".into()),
            ..Default::default()
        };
        let mut screen = Screen::sized(&mut app, content(display));
        open(&mut app, &mut screen, "Options avancées");
        let mut reached = Vec::new();
        for _ in 0..40 {
            screen.press(&mut app, egui::Key::Tab);
            let (name, visible) = screen.focused().unwrap();
            assert!(
                visible,
                "{name} {display:?} {:?}",
                screen.find(&name).map(|n| n.1.bounds())
            );
            if name == "Chiffrer" && reached.len() > 5 {
                break;
            }
            reached.push(name);
        }
        let place = |name| reached.iter().position(|n| n == name).unwrap();
        assert!(place("Options avancées") < place("Réduire la taille"));
        assert!(place("Réduire la taille") < place("Rendre méconnaissable"));
        assert!(place("Rendre méconnaissable") < place("Créer un fichier-clé…"));
        // Le bouton vient après le formulaire, comme à l'écran.
        assert_eq!(screen.focused().unwrap().0, "Chiffrer", "{reached:?}");
        app.options.shred_after = true;
        screen.press(&mut app, egui::Key::Space);
        assert!(app.confirming);
    }
}

#[test]
fn every_warning_of_a_decryption_leaves_the_button_visible() {
    let heavy = cryptfile::crypto::cost::HeavyFile {
        kdf: cryptfile::crypto::kdf::KdfParams::paranoid(),
        salt: [0; 32],
    };
    let displays = DISPLAYS.map(content);
    for size in displays.into_iter().chain([MIN_SIZE]) {
        let mut app = App {
            selection: chosen(&["a.crypt", "b.bin", "c.txt"]),
            action: Action::Decrypt,
            interrupted: vec!["reste".into()],
            report: Some(report()),
            ..Default::default()
        };
        app.heavy.add(vec![("a.crypt".into(), heavy.clone())]);
        let mut screen = Screen::sized(&mut app, size);
        open(&mut app, &mut screen, "interrompue");
        for shown in ["l'ouvrez pas", "ne semblent pas chiffrés", "abîmés"] {
            assert!(screen.find(shown).is_some(), "{shown}");
        }
        assert_visible(&screen, "  Déchiffrer  ", &format!("{size:?}"));
    }
}

#[test]
fn a_new_report_is_shown_even_after_scrolling() {
    let mut app = App {
        selection: chosen(&["a.txt"]),
        ..Default::default()
    };
    let mut screen = Screen::sized(&mut app, content(DISPLAYS[2]));
    open(&mut app, &mut screen, "Options avancées");
    tab_to(&mut app, &mut screen, "Choisir un fichier-clé…");
    let (_, title) = screen.find("cryptfile").unwrap();
    assert!(!screen.is_visible(title), "la page devait avoir défilé");

    app.finish(outcome(vec![Err("disque plein".into())]));
    screen.show(&mut app, Vec::new());
    screen.show(&mut app, Vec::new());
    assert_visible(&screen, "disque plein", "après l'échec");
}

#[test]
fn the_keyboard_reaches_every_chosen_element() {
    let names: Vec<String> = (0..12).map(|i| format!("{i}.txt")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut app = App {
        selection: chosen(&names),
        ..Default::default()
    };
    let mut screen = Screen::new(&mut app);
    for _ in 0..names.len() {
        screen.press(&mut app, egui::Key::Tab);
        assert_eq!(screen.focused(), Some(("Retirer".into(), true)));
    }
    assert!(screen.find("11.txt").is_some());
    screen.press(&mut app, egui::Key::Tab);
    assert_eq!(screen.focused().unwrap().0, "Ajouter des fichiers…");
}

#[test]
fn a_new_size_warning_is_entirely_visible() {
    let tmp = tempfile::TempDir::new().unwrap();
    for display in DISPLAYS {
        let mut app = App::default();
        app.selection.add(vec![tmp.path().to_path_buf()]);
        let mut screen = Screen::sized(&mut app, content(display));
        open(&mut app, &mut screen, "Options avancées");
        request(
            &mut app,
            &mut screen,
            "Rendre méconnaissable",
            Request::Click,
        );
        assert!(app.options.deniable);
        let (_, warning) = screen.find("peut trahir").unwrap();
        // La page qui défile s'arrête avant ce texte.
        let (_, result) = screen.find("Résultat :").unwrap();
        let (warning, result) = (warning.bounds().unwrap(), result.bounds().unwrap());
        assert!(
            warning.y0 >= 0.0 && warning.y1 <= result.y0 - 12.0,
            "{display:?} {warning:?} {result:?}"
        );
    }
}
