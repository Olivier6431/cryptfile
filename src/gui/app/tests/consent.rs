//! Accord pour les fichiers trop coûteux : précis, et valable une seule fois.

use super::*;
use cryptfile::crypto::kdf::MAX_MEMORY_KIB;
use cryptfile::format::header::Header;

/// Un dossier `d` avec `a.crypt` et `b.crypt`, valides puis rendus trop coûteux.
fn trapped_folder(tmp: &tempfile::TempDir) -> PathBuf {
    let dir = tmp.path().join("d");
    std::fs::create_dir(&dir).unwrap();
    let files = ["a", "b", "0"].map(|file| dir.join(file));
    for file in &files {
        std::fs::write(file, b"contenu").unwrap();
    }
    let mut app = App::default();
    app.select(vec![dir.clone()]);
    app.password = Zeroizing::new("motdepasse".into());
    app.options.per_file = true;
    assert!(launch_and_wait(&mut app).is_success());
    for file in files {
        std::fs::remove_file(file).unwrap();
    }
    forge(&dir.join("a.crypt"), MAX_MEMORY_KIB, 4);
    forge(&dir.join("b.crypt"), MAX_MEMORY_KIB, 4);
    dir
}

/// Change le coût annoncé par l'en-tête.
fn forge(file: &Path, memory_kib: u32, iterations: u32) {
    let bytes = std::fs::read(file).unwrap();
    let mut header = Header::read_from(&mut &bytes[..]).unwrap();
    let body = header.encoded_size();
    header.argon2_mem_kib = memory_kib;
    header.argon2_iter = iterations;
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[body..]);
    std::fs::write(file, forged).unwrap();
}

/// `sources` choisis et prêts à être déchiffrés.
fn ready(sources: Vec<PathBuf>) -> App {
    let mut app = App::default();
    app.select(sources);
    app.action = Action::Decrypt;
    app.password = Zeroizing::new("motdepasse".into());
    app
}

/// Un fichier piégé est refusé avant de commencer, même au milieu d'un dossier.
#[test]
fn heavy_files_are_refused_until_the_user_agrees() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = trapped_folder(&tmp);
    let path = dir.join("b.crypt");
    for target in [&dir, &path] {
        let mut app = ready(vec![target.clone()]);
        let report = launch_and_wait(&mut app);
        assert!(report.failed[0].contains("piégé"), "{:?}", report.failed);
        // L'accord porte sur tout le dossier : chaque fichier est nommé.
        let names = ["a.crypt : 4096 Mio", "b.crypt : 4096 Mio"];
        let named = names.iter().all(|n| report.failed[0].contains(n));
        assert_eq!(named, target == &dir, "{:?}", report.failed);
        assert!(!app.heavy.is_empty() && !app.heavy.accepted);
        assert!(!dir.join("0").exists(), "dossier traité à moitié");
        show_frame(&mut app, &[]);
    }
}

#[test]
fn consent_names_the_refused_files_and_is_used_once() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = trapped_folder(&tmp);
    let light = tmp.path().join("leger.crypt");
    std::fs::write(&light, b"illisible").unwrap();
    let mut app = ready(vec![dir.join("a.crypt"), light, dir.join("b.crypt")]);
    launch_and_wait(&mut app);

    // Sans accord, rien n'est accepté.
    assert!(app.heavy.take_consent().is_empty());
    app.heavy.accepted = true;
    let accepted: Vec<_> = app.heavy.take_consent();
    let names: Vec<_> = accepted.iter().map(|(p, _)| name(p)).collect();
    assert_eq!(names, ["a.crypt", "b.crypt"]);
    // Déjà utilisé.
    assert!(!app.heavy.accepted && app.heavy.take_consent().is_empty());
    assert!(!app.heavy.is_empty(), "la question reste affichée");
}

#[test]
fn changing_the_selection_withdraws_the_consent() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = trapped_folder(&tmp);
    let mut app = ready(vec![dir.join("a.crypt"), dir.join("b.crypt")]);
    launch_and_wait(&mut app);

    // Élément retiré : l'accord est à redonner, pour ce qui reste.
    app.heavy.accepted = true;
    let mut rest = Selection::default();
    rest.add(vec![dir.join("b.crypt")]);
    app.heavy.keep_only(&rest);
    assert!(!app.heavy.accepted);
    app.heavy.accepted = true;
    assert_eq!(app.heavy.take_consent().len(), 1);

    // Élément ajouté.
    app.heavy.accepted = true;
    app.select(vec!["autre.crypt".into()]);
    assert!(app.heavy.is_empty() && !app.heavy.accepted);
}

/// Le fichier est remplacé ou modifié après l'accord : il est de nouveau refusé.
#[test]
fn consent_does_not_cover_a_changed_file() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = trapped_folder(&tmp);
    let (first, second) = (dir.join("a.crypt"), dir.join("b.crypt"));
    let original = std::fs::read(&first).unwrap();
    // Coût différent, ou autre fichier au même endroit.
    let changes: [&dyn Fn(); 2] = [&|| forge(&first, MAX_MEMORY_KIB, 5), &|| {
        assert!(std::fs::copy(&second, &first).unwrap() > 0)
    }];
    for target in [&dir, &first] {
        for change in changes {
            let mut app = ready(vec![target.clone()]);
            launch_and_wait(&mut app);
            app.heavy.accepted = true;
            change();
            let report = launch_and_wait(&mut app);
            assert!(report.failed[0].contains("piégé"), "{:?}", report.failed);
            assert!(!app.heavy.accepted);
            std::fs::write(&first, &original).unwrap();
        }
    }
}
