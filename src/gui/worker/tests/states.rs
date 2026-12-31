//! Les quatre états d'une publication, jusqu'à ce que l'utilisateur voit.

use cryptfile::pipeline::output::PublicationError;

use super::*;

/// Ce que la fenêtre garde après une opération sur `a.crypt` terminée par `result`.
fn shown(result: Result<String>) -> (App, bool, String) {
    let mut app = App::default();
    app.select(vec![PathBuf::from("a.crypt")]);
    app.finish(Outcome {
        items: vec![Item {
            result: result.map_err(|e| Job::failure(&e)),
            repaired: Vec::new(),
            heavy: Vec::new(),
        }],
    });
    let report = app.report.clone().unwrap();
    let text = [report.done.clone(), report.failed.clone()].concat();
    (app, report.is_success(), text.join("\n"))
}

#[test]
fn only_a_confirmed_publication_is_shown_as_a_success() {
    let cause = || std::io::Error::other("panne");
    let uncertain = PublicationError::Uncertain {
        output: "dossier/sortie".into(),
        cause: cause(),
    };
    let unknown = PublicationError::Unknown {
        output: "dossier/sortie".into(),
        temp: "dossier/reste.tmp".into(),
        clear: true,
        cause: cause(),
    };

    let (_, success, _) = shown(Ok("Déchiffré : a".into()));
    assert!(success);
    for (error, expected) in [
        (cause().into(), &["panne"][..]),
        (
            uncertain.into(),
            &["dossier/sortie", "est complet", "départ est gardé"],
        ),
        (
            unknown.into(),
            &["dossier/sortie", "dossier/reste.tmp", "en clair", "gardé"],
        ),
    ] {
        // Même avec un autre message ajouté autour.
        let error: anyhow::Error = anyhow::Error::context(error, "contexte");
        let (app, success, text) = shown(Err(error));
        assert!(!success);
        for part in expected {
            assert!(text.contains(part), "{part} : {text}");
        }
        // L'élément reste choisi : rien n'est considéré comme terminé.
        assert_eq!(app.selection.len(), 1);
    }
}
