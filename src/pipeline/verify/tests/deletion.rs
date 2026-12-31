//! Suppression après vérification : seul ce qui a été comparé disparaît.

use super::*;

/// Un dossier `d` et son fichier chiffré.
fn encrypted_dir(tmp: &TempDir) -> (PathBuf, PathBuf) {
    let dir = sample_dir(tmp.path());
    let enc = tmp.path().join("d.crypt");
    encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();
    (dir, enc)
}

fn verified(dir: &Path, enc: &Path) -> Verified {
    verify_encrypted(dir, enc, &config(Flags::empty())).unwrap()
}

/// Sans verrou obligatoire, rien n'est supprimé automatiquement.
#[cfg(not(windows))]
#[test]
fn deletion_is_disabled_without_mandatory_locks() {
    let tmp = TempDir::new().unwrap();
    let (dir, enc) = encrypted_dir(&tmp);
    let error = verified(&dir, &enc).delete_source().unwrap_err();
    assert!(error.to_string().contains("que sous Windows"), "{error:#}");
    assert!(verified(&dir, &enc).delete_encrypted().is_err());
    assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"fichier A");
    assert!(enc.exists());
}

#[cfg(unix)]
#[test]
fn links_are_refused_in_a_folder_and_as_a_source() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new().unwrap();
    let outside = tmp.path().join("ailleurs");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("important"), b"important").unwrap();
    for target in [outside.clone(), outside.join("important")] {
        let sub = TempDir::new().unwrap();
        let dir = sample_dir(sub.path());
        symlink(&target, dir.join("lien")).unwrap();
        let enc = sub.path().join("d.crypt");
        encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();
        assert!(verify_encrypted(&dir, &enc, &config(Flags::empty())).is_err());
    }
    let link = tmp.path().join("lien");
    symlink(&outside, &link).unwrap();
    let enc = tmp.path().join("l.crypt");
    encrypt_dir(&link, &enc, &config(Flags::empty()), None).unwrap();
    assert!(verify_encrypted(&link, &enc, &config(Flags::empty())).is_err());
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::pipeline::decrypt::decrypt;

    fn decryption() -> DecryptConfig {
        DecryptConfig {
            password: config(Flags::empty()).password,
            ..Default::default()
        }
    }

    #[test]
    fn verified_folder_disappears_and_can_be_restored() {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = encrypted_dir(&tmp);
        verified(&dir, &enc).delete_source().unwrap();
        assert!(!dir.exists());
        decrypt(&enc, &dir, &decryption(), None).unwrap();
        verify_decrypted(&dir, &enc, &decryption())
            .unwrap()
            .delete_encrypted()
            .unwrap();
        assert!(!enc.exists());
        assert_eq!(fs::read(dir.join("sous").join("b.bin")).unwrap(), sample());
        assert!(dir.join("sous").join("vide").is_dir());
    }

    #[test]
    fn elements_added_after_the_verification_are_kept() {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = encrypted_dir(&tmp);
        let verified = verified(&dir, &enc);
        fs::write(dir.join("sous").join("nouveau"), b"important").unwrap();
        fs::create_dir(dir.join("autre")).unwrap();
        let error = verified.delete_source().unwrap_err();
        assert!(format!("{error:#}").contains("ajoutés"), "{error:#}");
        assert_eq!(
            fs::read(dir.join("sous").join("nouveau")).unwrap(),
            b"important"
        );
        assert!(dir.join("autre").is_dir());
        assert!(enc.exists());
    }

    #[test]
    fn verified_files_cannot_change_before_their_deletion() {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = encrypted_dir(&tmp);
        let verified = verified(&dir, &enc);
        for path in [&dir.join("a.txt"), &enc] {
            assert!(fs::write(path, b"nouveau").is_err());
            assert!(fs::remove_file(path).is_err());
            assert!(fs::rename(path, tmp.path().join("deplace")).is_err());
        }
        assert!(fs::rename(&dir, tmp.path().join("deplace")).is_err());
        verified.delete_source().unwrap();
        decrypt(&enc, &dir, &decryption(), None).unwrap();
        assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"fichier A");
    }

    /// Un seul fichier douteux suffit : aucun autre n'est touché.
    #[test]
    fn nothing_is_deleted_if_one_file_got_a_second_name() {
        let tmp = TempDir::new().unwrap();
        for linked in ["a.txt", "d.crypt"] {
            let sub = tmp.path().join(linked).with_extension("essai");
            fs::create_dir(&sub).unwrap();
            let dir = sample_dir(&sub);
            let enc = sub.join("d.crypt");
            encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();
            let verified = verified(&dir, &enc);
            let target = if linked == "a.txt" {
                dir.join(linked)
            } else {
                enc.clone()
            };
            fs::hard_link(&target, sub.join("second")).unwrap();
            assert!(verified.delete_source().is_err());
            assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"fichier A");
            assert_eq!(fs::read(dir.join("sous").join("b.bin")).unwrap(), sample());
        }
    }

    #[test]
    fn junction_in_the_folder_is_refused_and_its_target_kept() {
        let tmp = TempDir::new().unwrap();
        let dir = sample_dir(tmp.path());
        let outside = tmp.path().join("ailleurs");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("important"), b"important").unwrap();
        let created = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([dir.join("lien"), outside.clone()])
            .output()
            .unwrap();
        assert!(created.status.success());
        let enc = tmp.path().join("d.crypt");
        encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();
        let error = verify_encrypted(&dir, &enc, &config(Flags::empty())).unwrap_err();
        assert!(format!("{error:#}").contains("lien"), "{error:#}");
        assert_eq!(fs::read(outside.join("important")).unwrap(), b"important");
    }

    #[test]
    fn encrypted_file_is_kept_if_the_output_changed_or_disappeared() {
        let tmp = TempDir::new().unwrap();
        let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
        fs::write(&source, b"secret").unwrap();
        encrypt(&source, &enc, &config(Flags::empty()), None).unwrap();
        fs::write(&source, b"SECRET").unwrap();
        assert!(verify_decrypted(&source, &enc, &decryption()).is_err());
        fs::remove_file(&source).unwrap();
        assert!(verify_decrypted(&source, &enc, &decryption()).is_err());
        assert!(enc.exists());
    }
}

/// Un dossier sans fichier : seul le contrôle initial regarde le fichier chiffré.
#[cfg(windows)]
#[test]
fn empty_folder_is_kept_if_the_encrypted_file_changed() {
    let tmp = TempDir::new().unwrap();
    let (dir, enc) = (tmp.path().join("d"), tmp.path().join("d.crypt"));
    fs::create_dir_all(dir.join("vide")).unwrap();
    encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();
    let checked = verified(&dir, &enc);
    fs::hard_link(&enc, tmp.path().join("autre nom")).unwrap();
    let error = checked.delete_source().unwrap_err();
    assert!(format!("{error:#}").contains("plusieurs noms"), "{error:#}");
    assert!(dir.join("vide").is_dir() && enc.exists());
}

/// Rien n'est supprimé, même les premiers fichiers, si le dernier a déjà changé.
#[cfg(windows)]
#[test]
fn nothing_is_deleted_if_one_original_already_changed() {
    let tmp = TempDir::new().unwrap();
    let (dir, enc) = encrypted_dir(&tmp);
    let files = crate::util::list_files(&dir).unwrap();
    for file in &files {
        let checked = verified(&dir, &enc);
        let second = tmp.path().join("autre nom");
        fs::hard_link(file, &second).unwrap();
        let error = checked.delete_source().unwrap_err();
        assert!(!error.is::<PartialDeletion>(), "{error:#}");
        assert_eq!(crate::util::list_files(&dir).unwrap(), files);
        fs::remove_file(second).unwrap();
    }
}
