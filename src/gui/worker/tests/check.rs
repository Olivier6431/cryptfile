//! Vérification lancée depuis la fenêtre.

use super::*;

/// Chiffre `names` dans le dossier `d`, avec Reed-Solomon.
fn encrypted(tmp: &TempDir, names: &[&str]) -> PathBuf {
    let dir = tmp.path().join("d");
    let options = Options {
        reed_solomon: true,
        ..Default::default()
    };
    for name in names {
        let file = dir.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, vec![7; 5000]).unwrap();
        run(&file, Action::Encrypt, &options).unwrap();
        fs::remove_file(file).unwrap();
    }
    dir
}

/// Abîme `count` octets voisins vers la fin du fichier.
fn damage(path: &Path, count: usize) {
    let mut bytes = fs::read(path).unwrap();
    let start = bytes.len() - 600;
    bytes[start..start + count]
        .iter_mut()
        .for_each(|b| *b ^= 0xFF);
    fs::write(path, bytes).unwrap();
}

fn contents(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let files = cryptfile::util::list_files(dir).unwrap();
    let read = |f: PathBuf| (f.clone(), fs::read(f).unwrap());
    files.into_iter().map(read).collect()
}

#[test]
fn each_state_of_a_file_has_its_own_message() {
    let tmp = TempDir::new().unwrap();
    let file = encrypted(&tmp, &["a"]).join("a.crypt");
    let checked = || {
        let before = contents(tmp.path());
        let job = job(&file, Action::Check, &Options::default());
        let result = job.run(&ProgressBar::hidden());
        assert_eq!(contents(tmp.path()), before, "rien n'est écrit");
        let message = result.map_err(|e| Job::failure(&e).message);
        (message, job.repaired.take())
    };

    assert_eq!(checked(), (Ok("Intact : a.crypt".into()), vec![]));

    damage(&file, 2);
    let (message, repaired) = checked();
    assert_eq!(message.unwrap(), "Abîmé, mais réparable : a.crypt");
    assert_eq!(repaired, ["a.crypt"]);

    damage(&file, 100);
    let message = checked().0.unwrap_err();
    assert!(message.starts_with("Fichier illisible"), "{message}");

    // Un mot de passe refusé ne dit pas que le fichier est abîmé.
    let mut job = job(&file, Action::Check, &Options::default());
    job.password = Zeroizing::new("autre".into());
    let error = job.run(&ProgressBar::hidden()).unwrap_err();
    let message = Job::failure(&error).message;
    assert_eq!(message, "Vérification impossible: Mot de passe incorrect");
}

#[test]
fn one_bad_file_does_not_stop_the_folder() {
    let tmp = TempDir::new().unwrap();
    let dir = encrypted(&tmp, &["a", "b", "s/c", "s/d"]);
    fs::write(dir.join("autre.txt"), b"pas chiffre").unwrap();
    let message = run(&dir, Action::Check, &Options::default()).unwrap();
    assert_eq!(message, "4 fichier(s) lisible(s) dans d");

    damage(&dir.join("a.crypt"), 100);
    damage(&dir.join("s").join("c.crypt"), 2);
    let before = contents(&dir);
    let job = job(&dir, Action::Check, &Options::default());
    let error = job.run(&ProgressBar::hidden()).unwrap_err();
    let message = Job::failure(&error).message;
    assert!(message.starts_with("4 fichier(s) vérifié(s), 1 en échec"));
    assert!(message.contains("a.crypt : Fichier illisible"), "{message}");
    // Avec son sous-dossier, pour le retrouver.
    let damaged = Path::new("s").join("c.crypt").display().to_string();
    assert_eq!(job.repaired.take(), [damaged]);
    assert_eq!(contents(&dir), before);
}

#[test]
fn a_folder_without_encrypted_file_is_not_called_intact() {
    let tmp = TempDir::new().unwrap();
    let error = run(&sample(&tmp), Action::Check, &Options::default()).unwrap_err();
    assert!(error.to_string().contains("Aucun fichier .crypt"));
}

#[test]
fn cancelled_check_is_not_a_success() {
    let tmp = TempDir::new().unwrap();
    let dir = encrypted(&tmp, &["a"]);
    for path in [dir.clone(), dir.join("a.crypt")] {
        let job = job(&path, Action::Check, &Options::default());
        job.cancel.request();
        let failure = Job::failure(&job.run(&ProgressBar::hidden()).unwrap_err());
        assert!(failure.harmless, "{}", failure.message);
    }
}

/// Le coût anormal d'un fichier est signalé, et un accord permet de continuer.
#[test]
fn costly_file_is_listed_for_consent() {
    use cryptfile::format::header::Header;
    let tmp = TempDir::new().unwrap();
    let dir = encrypted(&tmp, &["a", "b"]);
    let file = dir.join("a.crypt");
    let bytes = fs::read(&file).unwrap();
    let mut header = Header::read_from(&mut &bytes[..]).unwrap();
    let body = header.encoded_size();
    header.argon2_mem_kib = 2 * 1024 * 1024;
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[body..]);
    fs::write(&file, forged).unwrap();

    for path in [&file, &dir] {
        let job = job(path, Action::Check, &Options::default());
        job.run(&ProgressBar::hidden()).unwrap_err();
        let refused = job.refused.take();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].0, file);
    }
}
