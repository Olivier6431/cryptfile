//! Ce que la fenêtre montre pendant et après une vérification.

use super::*;

/// Tous les textes affichés, dans une fenêtre à sa taille d'ouverture.
fn texts(app: &mut App) -> Vec<(String, egui::Rect)> {
    let size = egui::vec2(460.0, 720.0);
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
        ..Default::default()
    };
    let output = egui::Context::default().run_ui(input, |ui| app.show(ui));
    let shapes = output.shapes.iter();
    let found = shapes.filter_map(|s| match &s.shape {
        egui::Shape::Text(t) => Some((t.galley.text().trim().to_owned(), t.visual_bounding_rect())),
        _ => None,
    });
    let found = found.collect();
    output.drop_without_applying_deltas();
    found
}

fn shows(app: &mut App, text: &str) -> bool {
    texts(app).iter().any(|(t, _)| t.contains(text))
}

fn checking(names: &[&str]) -> App {
    App {
        selection: chosen(names),
        action: Action::Check,
        ..Default::default()
    }
}

#[test]
fn every_action_fits_in_the_window() {
    let shown = texts(&mut checking(&["a.crypt"]));
    for label in ["Chiffrer", "Déchiffrer", "Vérifier", "Supprimer"] {
        let found: Vec<_> = shown.iter().filter(|(t, _)| t == label).collect();
        assert!(!found.is_empty(), "{label} manque");
        assert!(found.iter().all(|(_, r)| r.right() <= 460.0), "{label}");
    }
}

#[test]
fn a_check_needs_a_password_and_announces_no_output() {
    let mut app = checking(&["a.crypt"]);
    app.options.shred_after = true;
    assert_eq!(app.missing(), Some("Saisissez un mot de passe."));
    app.password.push('x');
    assert!(app.missing().is_none());
    assert!(shows(&mut app, "rien n'est écrit"));
    assert!(!shows(&mut app, "Résultat :"));
    assert!(!shows(&mut app, "Supprimer les"));
}

#[test]
fn a_damaged_file_does_not_look_like_a_healthy_one() {
    let done = |app: &mut App, repaired: &[&str]| {
        let mut outcome = outcome(vec![Ok("bilan".into())]);
        outcome.items[0].repaired = repaired.iter().map(|&r| r.into()).collect();
        app.finish(outcome);
    };
    let mut app = checking(&["a.crypt"]);
    done(&mut app, &[]);
    assert!(shows(&mut app, "✔  bilan") && !shows(&mut app, "⚠"));

    let mut app = checking(&["a.crypt"]);
    done(&mut app, &["a.crypt"]);
    assert!(shows(&mut app, "⚠  bilan") && !shows(&mut app, "✔"));
    assert!(shows(&mut app, "encore réparables"));
    assert!(shows(&mut app, "Déchiffrez ces"));
}

/// Même au milieu d'autres résultats, dont un échec.
#[test]
fn a_damaged_file_stands_out_among_others() {
    let mut app = checking(&["a", "b", "c"]);
    let mut outcome = outcome(vec![
        Ok("Intact : a".into()),
        Ok("Réparable : b".into()),
        Err("illisible".into()),
    ]);
    outcome.items[1].repaired = vec!["b".into()];
    app.finish(outcome);
    assert!(shows(&mut app, "✔  Intact : a"));
    assert!(shows(&mut app, "⚠  Réparable : b"));
    assert!(shows(&mut app, "⚠  c : illisible"));
}
