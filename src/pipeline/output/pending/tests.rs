mod abandoned;

use std::io::Write;

use super::*;
#[cfg(windows)]
use crate::util::Leftover;
use tempfile::TempDir;

fn count(dir: &TempDir) -> usize {
    fs::read_dir(dir.path()).unwrap().count()
}

/// Un temporaire en clair, prêt à être validé. `vanishing` : effacé par le système.
fn written(output: &Path, vanishing: bool) -> PendingOutput {
    let pending = PendingOutput::create_with(output, Contents::Clear, vanishing).unwrap();
    pending.file().unwrap().write_all(CONTENT).unwrap();
    pending
}

const CONTENT: &[u8] = b"contenu en clair";

/// Les deux genres de fichier temporaire, si le système les propose.
fn kinds() -> impl Iterator<Item = bool> {
    let supported = cfg!(any(windows, target_os = "linux"));
    [false, true].into_iter().take(1 + usize::from(supported))
}

/// Le reste des tests n'essaierait sinon que l'ancien chemin, sans le dire.
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn this_system_supports_vanishing_files() {
    let tmp = TempDir::new().unwrap();
    assert!(vanishing::is_supported(&tmp.path().join("out")));
    assert!(!vanishing::is_supported(
        &tmp.path().join("absent").join("a")
    ));
    assert_eq!(count(&tmp), 0);
}

#[test]
fn persist_never_replaces_a_file_that_appeared_meanwhile() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    for vanishing in kinds() {
        let pending = written(&out, vanishing);
        fs::write(&out, b"apparu entre-temps").unwrap();
        let error = pending.persist(&out, false).unwrap_err();
        assert!(error.to_string().contains("existe déjà"), "{error:#}");
        assert_eq!(fs::read(&out).unwrap(), b"apparu entre-temps");
        assert_eq!(count(&tmp), 1); // Temporaire nettoyé.
        fs::remove_file(&out).unwrap();
    }
}

#[test]
fn persisted_file_is_complete_and_has_one_name() {
    let tmp = TempDir::new().unwrap();
    for vanishing in kinds() {
        for (name, overwrite) in [("a", false), ("a", true), ("é 文", false)] {
            let out = tmp.path().join(name);
            if overwrite {
                fs::write(&out, b"ancien contenu, plus long que le nouveau").unwrap();
            }
            written(&out, vanishing).persist(&out, overwrite).unwrap();
            assert_eq!(fs::read(&out).unwrap(), CONTENT);
            let facts = crate::util::identity::of_path(&out).unwrap();
            assert_eq!(facts.links, 1);
        }
        assert_eq!(count(&tmp), 2);
        fs::remove_file(tmp.path().join("a")).unwrap();
        fs::remove_file(tmp.path().join("é 文")).unwrap();
    }
}

#[test]
fn dropped_output_leaves_nothing() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    for vanishing in kinds() {
        drop(written(&out, vanishing));
        assert_eq!(count(&tmp), 0);
    }
    drop(PendingDir::create(&out).unwrap());
    let dir = PendingDir::create(&out).unwrap();
    fs::write(dir.path().join("a"), b"a").unwrap();
    dir.discard().unwrap();
    assert_eq!(count(&tmp), 0);
}

/// Un système sans liens physiques (FAT) passe par une réservation du nom.
#[test]
fn file_is_published_without_hard_links() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    let unsupported = || Err(io::ErrorKind::Unsupported.into());

    let mut pending = written(&out, false);
    pending.file = None;
    pending.publish_closed(&out, unsupported()).unwrap();
    pending.settled = true;
    drop(pending);
    assert_eq!(fs::read(&out).unwrap(), CONTENT);

    fs::write(&out, b"apparu entre-temps").unwrap();
    let mut pending = written(&out, false);
    pending.file = None;
    let error = pending.publish_closed(&out, unsupported()).unwrap_err();
    assert!(error.to_string().contains("existe déjà"), "{error:#}");
    drop(pending);
    assert_eq!(fs::read(&out).unwrap(), b"apparu entre-temps");
    assert_eq!(count(&tmp), 1);
}

/// Le contenu publié ne doit jamais être écrasé, même si le nom temporaire reste.
#[cfg(windows)]
#[test]
fn leftover_temporary_name_does_not_damage_the_result() {
    use std::os::windows::fs::OpenOptionsExt;
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    let mut pending = written(&out, false);
    pending.file = None;
    let linked = fs::hard_link(&pending.temp, &out);
    let mut options = OpenOptions::new();
    // Partage la lecture et l'écriture, mais pas la suppression.
    let lock = options.read(true).share_mode(3).open(&pending.temp);
    let error = pending.publish_closed(&out, linked).unwrap_err();
    assert!(error.is::<Leftover>(), "{error:#}");
    assert!(pending.settled);
    drop(pending);
    drop(lock);
    assert_eq!(fs::read(&out).unwrap(), CONTENT);
}

#[test]
fn missing_folder_is_an_error() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("absent").join("out");
    assert!(PendingOutput::create(&out, Contents::Clear).is_err());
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
    let (from, to) = (tmp.path().join("a"), tmp.path().join("b"));
    fs::write(&from, CONTENT).unwrap();
    let mut options = OpenOptions::new();
    let lock = options.read(true).share_mode(0).open(&from).unwrap();
    let mut lock = Some(lock);
    let mut attempts = 0;
    patiently(|| {
        attempts += 1;
        if attempts == 3 {
            lock = None; // Libéré au troisième essai, sans dépendre du temps.
        }
        fs::rename(&from, &to)
    })
    .unwrap();
    assert_eq!((attempts, fs::read(&to).unwrap()), (3, CONTENT.to_vec()));
}

#[cfg(windows)]
#[test]
fn temporary_file_is_unreadable_while_written() {
    let tmp = TempDir::new().unwrap();
    for vanishing in kinds() {
        let pending = written(&tmp.path().join("out"), vanishing);
        assert!(fs::read(&pending.temp).is_err());
        assert!(fs::remove_file(&pending.temp).is_err());
    }
}

#[cfg(unix)]
#[test]
fn temporary_file_is_private_until_it_is_complete() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let tmp = TempDir::new().unwrap();
    let (out, usual) = (tmp.path().join("out"), tmp.path().join("temoin"));
    fs::write(&usual, b"").unwrap();

    for vanishing in kinds() {
        let pending = written(&out, vanishing);
        let metadata = pending.file().unwrap().metadata().unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        // Sans nom, ou refusé par une autre instance de cryptfile.
        assert_eq!(pending.temp.exists(), !vanishing);
        assert!(crate::util::secure_delete(&pending.temp).is_err());
        pending.persist(&out, false).unwrap();
        assert_eq!(mode(&out), mode(&usual));
        fs::remove_file(&out).unwrap();
    }

    let dir = PendingDir::create(&out).unwrap();
    assert_eq!(mode(dir.path()), 0o700);
    let (out, usual) = (tmp.path().join("d"), tmp.path().join("temoin2"));
    fs::create_dir(&usual).unwrap();
    dir.persist(&out).unwrap();
    assert_eq!(mode(&out), mode(&usual));
}
