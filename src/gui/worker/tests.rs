//! Opérations complètes, telles que l'interface les lance.

use std::fs;

use anyhow::Result;
use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::*;

fn run(path: &Path, action: Action, options: &Options) -> Result<String> {
    job(path, action, options).run(&ProgressBar::hidden())
}

fn job(path: &Path, action: Action, options: &Options) -> Job {
    Job {
        path: path.to_path_buf(),
        action,
        password: Zeroizing::new("motdepasse".into()),
        options: options.clone(),
        cancel: Cancel::default(),
        repaired: RefCell::default(),
    }
}

/// Un dossier `d` contenant `x` et `cle`.
fn sample(tmp: &TempDir) -> PathBuf {
    let dir = tmp.path().join("d");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("x"), b"dans d").unwrap();
    fs::write(dir.join("cle"), b"cle").unwrap();
    dir
}

fn shredding() -> Options {
    Options {
        shred_after: true,
        ..Default::default()
    }
}

#[test]
fn deleted_sources_can_be_restored() {
    let tmp = TempDir::new().unwrap();
    let (dir, file) = (sample(&tmp), tmp.path().join("a.txt"));
    fs::write(&file, b"seul").unwrap();

    for path in [&dir, &file] {
        run(path, Action::Encrypt, &shredding()).unwrap();
        assert!(!path.exists());
        let encrypted = encrypted_path(path);
        run(&encrypted, Action::Decrypt, &shredding()).unwrap();
        assert!(!encrypted.exists());
    }
    assert_eq!(fs::read(dir.join("x")).unwrap(), b"dans d");
    assert_eq!(fs::read(&file).unwrap(), b"seul");
}

#[test]
fn existing_files_are_kept_and_another_name_is_used() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("a.txt");
    fs::write(&file, b"secret").unwrap();
    fs::write(tmp.path().join("a.txt.crypt"), b"ancien").unwrap();

    let message = run(&file, Action::Encrypt, &Options::default()).unwrap();
    assert!(message.contains("a (1).txt.crypt"));
    let encrypted = tmp.path().join("a.txt.crypt");
    assert_eq!(fs::read(&encrypted).unwrap(), b"ancien");

    fs::rename(tmp.path().join("a (1).txt.crypt"), &encrypted).unwrap();
    fs::write(&file, b"autre contenu").unwrap();
    let message = run(&encrypted, Action::Decrypt, &Options::default()).unwrap();
    assert!(message.contains("a (1).txt"));
    assert_eq!(fs::read(&file).unwrap(), b"autre contenu");
    assert_eq!(fs::read(tmp.path().join("a (1).txt")).unwrap(), b"secret");
}

#[test]
fn folder_can_be_processed_file_by_file() {
    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    let options = Options {
        per_file: true,
        ..shredding()
    };
    run(&dir, Action::Encrypt, &options).unwrap();
    assert!(dir.join("x.crypt").exists() && !dir.join("x").exists());
    run(&dir, Action::Decrypt, &options).unwrap();
    assert_eq!(fs::read(dir.join("x")).unwrap(), b"dans d");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
}

#[test]
fn existing_output_stops_the_folder_before_any_change() {
    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    fs::write(dir.join("x.crypt"), b"ancien").unwrap();
    let options = Options {
        per_file: true,
        ..shredding()
    };
    assert!(run(&dir, Action::Encrypt, &options).is_err());
    assert!(run(&dir, Action::Decrypt, &options).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
    assert_eq!(fs::read(dir.join("x.crypt")).unwrap(), b"ancien");
}

/// Un autre programme garde un fichier ouvert, sans partage.
#[cfg(windows)]
#[test]
fn locked_file_does_not_stop_the_folder_deletion() {
    use std::os::windows::fs::OpenOptionsExt;

    use cryptfile::util::list_files;

    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    fs::write(dir.join("z"), b"dernier").unwrap();
    let locked = dir.join("x");
    let mut options = fs::OpenOptions::new();
    let handle = options.read(true).share_mode(0).open(&locked).unwrap();

    let error = run(&dir, Action::Shred, &Options::default()).unwrap_err();
    let message = error.to_string();
    assert!(message.contains("2 fichier(s) supprimé(s), 1 en échec"));
    assert!(message.contains(&locked.display().to_string()));
    drop(handle);
    assert_eq!(list_files(&dir).unwrap(), [locked]);

    run(&dir, Action::Shred, &Options::default()).unwrap();
    assert!(!dir.exists());
}

#[test]
fn deleted_folder_leaves_no_empty_folder() {
    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    fs::create_dir_all(dir.join("sous").join("vide")).unwrap();
    fs::write(dir.join("sous").join("b"), b"b").unwrap();
    run(&dir, Action::Shred, &Options::default()).unwrap();
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn cancelled_operation_deletes_nothing() {
    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    let per_file = Options {
        per_file: true,
        ..shredding()
    };
    for (action, options) in [
        (Action::Shred, Options::default()),
        (Action::Encrypt, shredding()),
        (Action::Encrypt, per_file),
    ] {
        let job = job(&dir, action, &options);
        job.cancel.request();
        let error = job.run(&ProgressBar::hidden()).unwrap_err();
        assert!(Job::message(&error).starts_with("Annulé, rien"));
        assert_eq!(fs::read(dir.join("x")).unwrap(), b"dans d");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }
}

#[test]
fn real_error_is_shown_even_after_a_cancellation() {
    let tmp = TempDir::new().unwrap();
    let job = job(
        &tmp.path().join("absent"),
        Action::Shred,
        &Options::default(),
    );
    job.cancel.request();
    let error = job.run(&ProgressBar::hidden()).unwrap_err();
    assert!(Job::message(&error).contains("Fichier inaccessible"));
}

#[test]
fn cancelling_the_verification_keeps_both_files() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("a.txt");
    fs::write(&file, b"secret").unwrap();
    run(&file, Action::Encrypt, &Options::default()).unwrap();

    let job = job(&file, Action::Encrypt, &shredding());
    job.cancel.request();
    let encrypted = encrypted_path(&file);
    let result = Job::verify(&file, &encrypted, &job.encrypt_config());
    let message = Job::message(&result.unwrap_err());
    assert!(message.contains("a.txt.crypt"), "{message}");
    assert!(file.exists() && encrypted.exists());
}

#[test]
fn keyfile_inside_the_deleted_folder_is_refused() {
    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    for per_file in [false, true] {
        let options = Options {
            per_file,
            keyfiles: vec![dir.join("cle")],
            ..shredding()
        };
        assert!(run(&dir, Action::Encrypt, &options).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }
}

#[test]
fn every_option_reaches_the_file_and_opens_again() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("a.txt");
    let keyfiles = vec![tmp.path().join("k1"), tmp.path().join("k2")];
    fs::write(&file, b"secret").unwrap();
    fs::write(&keyfiles[0], b"cle 1").unwrap();
    fs::write(&keyfiles[1], b"cle 2").unwrap();
    let all = Options {
        compress: true,
        reed_solomon: true,
        paranoid: true,
        pad: true,
        keyfiles: keyfiles.clone(),
        keyfile_ordered: true,
        ..Default::default()
    };
    run(&file, Action::Encrypt, &all).unwrap();
    fs::remove_file(&file).unwrap();

    let encrypted = encrypted_path(&file);
    let bytes = fs::read(&encrypted).unwrap();
    let header = cryptfile::format::header::Header::read_from(&mut &bytes[..]).unwrap();
    assert_eq!(header.flags, Flags::all() - Flags::ARCHIVE);
    assert_eq!(header.argon2_mem_kib, KdfParams::paranoid().memory_kib);

    let mut wrong = all.clone();
    wrong.keyfiles.reverse();
    assert!(run(&encrypted, Action::Decrypt, &wrong).is_err());
    assert!(run(&encrypted, Action::Decrypt, &Options::default()).is_err());
    run(&encrypted, Action::Decrypt, &all).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"secret");
}

#[test]
fn repaired_files_are_named() {
    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    let options = Options {
        per_file: true,
        ..shredding()
    };
    run(&dir, Action::Encrypt, &options).unwrap();
    // L'en-tête est toujours réparable : un seul octet abîmé dans `x`.
    let damaged = dir.join("x.crypt");
    let mut bytes = fs::read(&damaged).unwrap();
    bytes[40] ^= 0xFF;
    fs::write(&damaged, bytes).unwrap();

    let job = job(&dir, Action::Decrypt, &options);
    job.run(&ProgressBar::hidden()).unwrap();
    assert_eq!(job.repaired.take(), ["x.crypt"]);
    assert_eq!(fs::read(dir.join("x")).unwrap(), b"dans d");
}

#[test]
fn deniable_output_has_no_revealing_extension() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("a.txt");
    fs::write(&file, b"secret").unwrap();
    let options = Options {
        deniable: true,
        ..Default::default()
    };
    run(&file, Action::Encrypt, &options).unwrap();
    fs::remove_file(&file).unwrap();
    let hidden = tmp.path().join("a.txt.bin");
    run(&hidden, Action::Decrypt, &Options::default()).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"secret");
}
