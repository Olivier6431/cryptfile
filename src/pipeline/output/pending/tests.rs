use std::io::Write;

use super::*;
use tempfile::TempDir;

fn count(dir: &TempDir) -> usize {
    fs::read_dir(dir.path()).unwrap().count()
}

/// Un temporaire écrit et fermé, prêt à être validé.
fn written(output: &Path) -> PendingOutput {
    let (pending, mut file) = PendingOutput::create(output).unwrap();
    file.write_all(b"contenu").unwrap();
    pending
}

#[test]
fn persist_never_replaces_a_file_that_appeared_meanwhile() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    for persist in [
        |p: PendingOutput, out: &Path| p.persist(out, false),
        |p: PendingOutput, out: &Path| p.persist_by_reservation(out),
    ] {
        let pending = written(&out);
        fs::write(&out, b"apparu entre-temps").unwrap();
        let error = persist(pending, &out).unwrap_err();
        assert!(error.to_string().contains("existe déjà"), "{error:#}");
        assert_eq!(fs::read(&out).unwrap(), b"apparu entre-temps");
        assert_eq!(count(&tmp), 1); // Temporaire nettoyé.
    }
}

#[test]
fn persisted_file_is_complete_and_has_one_name() {
    let tmp = TempDir::new().unwrap();
    for (name, overwrite) in [("a", false), ("a", true), ("é 文", false)] {
        let out = tmp.path().join(name);
        written(&out).persist(&out, overwrite).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"contenu");
        let facts = crate::util::identity::of_path(&out).unwrap();
        assert_eq!(facts.links, 1);
    }
    let out = tmp.path().join("fat");
    written(&out).persist_by_reservation(&out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"contenu");
    assert_eq!(count(&tmp), 3);
}

#[test]
fn dropped_output_leaves_nothing() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    let (pending, file) = PendingOutput::create(&out).unwrap();
    drop(file);
    drop(pending);
    drop(PendingDir::create(&out).unwrap());
    let dir = PendingDir::create(&out).unwrap();
    fs::write(dir.path().join("a"), b"a").unwrap();
    dir.discard().unwrap();
    assert_eq!(count(&tmp), 0);
}

#[test]
fn missing_folder_is_an_error() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("absent").join("out");
    assert!(PendingOutput::create(&out).is_err());
    assert!(PendingDir::create(&out).is_err());
}

#[test]
fn folder_never_replaces_anything() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("d");
    fs::create_dir(&out).unwrap();
    fs::write(out.join("important"), b"important").unwrap();
    fs::write(tmp.path().join("fichier"), b"important").unwrap();
    for occupied in [&out, &tmp.path().join("fichier")] {
        let pending = PendingDir::create(occupied).unwrap();
        fs::write(pending.path().join("a"), b"a").unwrap();
        let error = pending.persist(occupied).unwrap_err();
        assert!(error.to_string().contains("existe déjà"), "{error:#}");
    }
    assert_eq!(fs::read(out.join("important")).unwrap(), b"important");
    assert_eq!(fs::read(tmp.path().join("fichier")).unwrap(), b"important");
    // Même si la cible se remplit juste après le contrôle.
    let pending = PendingDir::create(&out).unwrap();
    assert!(fs::rename(pending.path(), &out).is_err());
    drop(pending);
    assert_eq!(count(&tmp), 2);

    let free = tmp.path().join("libre");
    PendingDir::create(&free).unwrap().persist(&free).unwrap();
    assert!(free.is_dir());
}

/// Un autre programme garde un instant le fichier ouvert.
#[cfg(windows)]
#[test]
fn short_lock_by_another_program_is_waited_for() {
    use std::os::windows::fs::OpenOptionsExt;
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    let pending = written(&out);
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(pending.path())
        .unwrap();
    let mut lock = Some(lock);
    let mut attempts = 0;
    patiently(|| {
        attempts += 1;
        if attempts == 3 {
            lock = None; // Libéré au troisième essai, sans dépendre du temps.
        }
        fs::rename(pending.path(), &out)
    })
    .unwrap();
    assert_eq!(
        (attempts, fs::read(&out).unwrap()),
        (3, b"contenu".to_vec())
    );
}

#[cfg(windows)]
#[test]
fn temporary_file_is_unreadable_while_written() {
    let tmp = TempDir::new().unwrap();
    let (pending, file) = PendingOutput::create(&tmp.path().join("out")).unwrap();
    assert!(fs::read(pending.path()).is_err());
    assert!(fs::remove_file(pending.path()).is_err());
    drop(file);
}

#[cfg(unix)]
#[test]
fn temporary_file_is_private_until_it_is_complete() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let tmp = TempDir::new().unwrap();
    let (out, usual) = (tmp.path().join("out"), tmp.path().join("temoin"));
    fs::write(&usual, b"").unwrap();

    let (pending, file) = PendingOutput::create(&out).unwrap();
    assert_eq!(mode(pending.path()), 0o600);
    // Une autre instance de cryptfile refuse d'y toucher.
    assert!(crate::util::secure_delete(pending.path()).is_err());
    drop(file);
    pending.persist(&out, false).unwrap();
    assert_eq!(mode(&out), mode(&usual));

    let dir = PendingDir::create(&out).unwrap();
    assert_eq!(mode(dir.path()), 0o700);
    let (out, usual) = (tmp.path().join("d"), tmp.path().join("temoin2"));
    fs::create_dir(&usual).unwrap();
    dir.persist(&out).unwrap();
    assert_eq!(mode(&out), mode(&usual));
}
