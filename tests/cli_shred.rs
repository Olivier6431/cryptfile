//! `encrypt --shred` ne supprime la source que si elle est récupérable.

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

fn cryptfile(dir: &Path, args: &[&str]) -> bool {
    let kdf = ["--argon2-memory", "64", "--argon2-iter", "1"];
    let extra: &[&str] = if args[0] == "encrypt" { &kdf } else { &[] };
    Command::new(env!("CARGO_BIN_EXE_cryptfile"))
        .current_dir(dir)
        .args(args)
        .args(["-p", "motdepasse"])
        .args(extra)
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn source_is_deleted_and_can_be_restored() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("d")).unwrap();
    fs::write(dir.join("d").join("x"), b"dans d").unwrap();
    fs::write(dir.join("a.txt"), b"seul").unwrap();

    assert!(cryptfile(dir, &["encrypt", "a.txt", "--shred"]));
    assert!(cryptfile(dir, &["encrypt", "d", "--shred"]));
    assert!(!dir.join("a.txt").exists() && !dir.join("d").exists());

    assert!(cryptfile(dir, &["decrypt", "a.txt.crypt", "--shred"]));
    assert!(cryptfile(dir, &["decrypt", "d.crypt", "--shred"]));
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"seul");
    assert_eq!(fs::read(dir.join("d").join("x")).unwrap(), b"dans d");
    assert!(!dir.join("a.txt.crypt").exists() && !dir.join("d.crypt").exists());
}

#[test]
fn keyfile_inside_the_deleted_folder_is_refused() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("d")).unwrap();
    fs::write(dir.join("d").join("cle"), b"cle").unwrap();

    for mode in [&["encrypt", "d"][..], &["encrypt", "d", "--per-file"][..]] {
        let args = [mode, &["--shred", "-k", "d/cle"][..]].concat();
        assert!(!cryptfile(dir, &args));
        assert_eq!(fs::read(dir.join("d").join("cle")).unwrap(), b"cle");
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1); // Rien n'a été créé.
    }
}
