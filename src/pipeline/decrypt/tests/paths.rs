//! Noms difficiles, droits refusés et plusieurs cryptfile à la fois.

use super::*;
use crate::pipeline::encrypt::encrypt_dir;
use crate::pipeline::{verify_decrypted, verify_encrypted};

#[test]
fn unicode_long_and_read_only_elements_are_restored() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("dossier é 文 🔐");
    // Plus de 260 caractères : limite historique de Windows.
    let deep = dir.join("x".repeat(100)).join("y".repeat(100)).join("z");
    fs::create_dir_all(&deep).unwrap();
    let long = deep.join("n".repeat(100));
    for file in [&long, &dir.join("ça, œuvre.txt"), &dir.join("vide")] {
        fs::write(file, file.as_os_str().as_encoded_bytes()).unwrap();
    }
    let protect = |read_only| {
        let mut permissions = fs::metadata(&long).unwrap().permissions();
        permissions.set_readonly(read_only);
        fs::set_permissions(&long, permissions).unwrap();
    };
    protect(true);

    let (enc, out) = (tmp.path().join("é.crypt"), tmp.path().join("sortie 文"));
    let config = enc_cfg(Flags::empty());
    encrypt_dir(&dir, &enc, &config, None).unwrap();
    drop(verify_encrypted(&dir, &enc, &config).unwrap());
    decrypt(&enc, &out, &dec_cfg(), None).unwrap();
    drop(verify_decrypted(&out, &enc, &dec_cfg()).unwrap());
    let restored = out.join(long.strip_prefix(&dir).unwrap());
    assert_eq!(
        fs::read(&restored).unwrap(),
        long.as_os_str().as_encoded_bytes()
    );

    let mut permissions = fs::metadata(&restored).unwrap().permissions();
    assert!(permissions.readonly());
    // Rend la suppression du dossier temporaire possible partout.
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(&restored, permissions).unwrap();
    protect(false);
}

/// Un dossier piégé avec un fichier protégé est quand même entièrement effacé.
#[test]
fn failed_extraction_removes_read_only_files_too() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_mode(0o444);
    builder
        .append_data(&mut header, "protege", &b"a"[..])
        .unwrap();
    let mut content = builder.into_inner().unwrap();
    content.truncate(1024);
    content.extend_from_slice(&[b'x'; 1024]);

    let tmp = TempDir::new().unwrap();
    let enc = tmp.path().join("enc");
    let config = enc_cfg(Flags::ARCHIVE);
    crate::pipeline::encrypt::encrypt_stream(&mut &content[..], &enc, &config, None).unwrap();
    assert!(decrypt(&enc, &tmp.path().join("out"), &dec_cfg(), None).is_err());
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
}

#[test]
fn simultaneous_operations_never_share_an_output() {
    let tmp = TempDir::new().unwrap();
    let dir = make_sample_dir(tmp.path());
    let (enc_dir, enc_file) = (tmp.path().join("d.crypt"), tmp.path().join("a.crypt"));
    encrypt_dir(&dir, &enc_dir, &enc_cfg(Flags::empty()), None).unwrap();
    encrypt(
        &dir.join("a.txt"),
        &enc_file,
        &enc_cfg(Flags::empty()),
        None,
    )
    .unwrap();
    for (enc, content) in [(&enc_file, ""), (&enc_dir, "a.txt")] {
        for round in 0..5 {
            let out = tmp.path().join(format!("sortie{round}{content}"));
            let start = std::sync::Barrier::new(4);
            let successes = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            decrypt(enc, &out, &dec_cfg(), None).is_ok()
                        })
                    })
                    .collect();
                let results = threads.into_iter().map(|t| t.join().unwrap());
                results.filter(|ok| *ok).count()
            });
            assert_eq!(successes, 1);
            let file = if content.is_empty() {
                out.clone()
            } else {
                out.join(content)
            };
            assert_eq!(fs::read(file).unwrap(), b"fichier A");
        }
    }
    assert!(crate::pipeline::output::interrupted_outputs(tmp.path()).is_empty());
}

/// Une sortie du même nom apparaît à chaque moment possible de l'opération.
#[test]
fn output_that_appears_meanwhile_is_never_touched() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let tmp = TempDir::new().unwrap();
    let dir = make_sample_dir(tmp.path());
    let enc = tmp.path().join("d.crypt");
    encrypt_dir(&dir, &enc, &enc_cfg(Flags::empty()), None).unwrap();
    for moment in 0..1000 {
        let out = tmp.path().join(format!("sortie{moment}"));
        let (seen, appearing) = (AtomicUsize::new(0), out.clone());
        let config = DecryptConfig {
            cancel: crate::util::Cancel::probing(move || {
                if seen.fetch_add(1, Ordering::SeqCst) == moment {
                    fs::create_dir(&appearing).unwrap();
                    fs::write(appearing.join("a.txt"), b"important").unwrap();
                }
            }),
            ..dec_cfg()
        };
        if decrypt(&enc, &out, &config, None).is_ok() {
            // L'opération était finie avant ce moment.
            assert!(moment > 2);
            assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"fichier A");
            return;
        }
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"important");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
    }
    panic!("l'opération ne se termine pas");
}

#[cfg(unix)]
#[test]
fn refused_folder_is_an_error_and_keeps_the_source() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let folder = tmp.path().join("protege");
    fs::create_dir(&folder).unwrap();
    let (plain, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&plain, b"secret").unwrap();
    encrypt(&plain, &enc, &enc_cfg(Flags::empty()), None).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).unwrap();
    assert!(decrypt(&enc, &folder.join("out"), &dec_cfg(), None).is_err());
    assert!(encrypt(&plain, &folder.join("out"), &enc_cfg(Flags::empty()), None).is_err());
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
    assert!(plain.exists() && enc.exists());
}
