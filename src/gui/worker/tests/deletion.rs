//! Suppression automatique après une opération.

use super::*;

#[cfg(not(windows))]
#[test]
fn automatic_deletion_is_refused_before_any_change() {
    let tmp = TempDir::new().unwrap();
    let dir = sample(&tmp);
    let options = Options {
        shred_after: true,
        ..Default::default()
    };
    for action in [Action::Encrypt, Action::Decrypt] {
        let path = dir.join("x");
        assert!(run(&path, action, &options).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"dans d");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }
}

#[cfg(windows)]
mod windows {
    use cryptfile::pipeline::{DecryptConfig, encrypt};

    use super::*;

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

    /// Écraser un de ses noms détruirait aussi les autres.
    #[test]
    fn original_with_several_names_is_kept() {
        let tmp = TempDir::new().unwrap();
        let (file, other) = (tmp.path().join("a"), tmp.path().join("b"));
        fs::write(&file, b"important").unwrap();
        fs::hard_link(&file, &other).unwrap();
        for action in [Action::Encrypt, Action::Shred] {
            let error = run(&file, action, &shredding()).unwrap_err();
            assert!(format!("{error:#}").contains("plusieurs noms"));
            assert_eq!(fs::read(&file).unwrap(), b"important");
            assert_eq!(fs::read(&other).unwrap(), b"important");
        }
    }

    /// La sortie a été modifiée ou retirée avant la suppression du fichier chiffré.
    #[test]
    fn encrypted_file_is_kept_unless_the_output_matches() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("a");
        fs::write(&file, b"secret").unwrap();
        run(&file, Action::Encrypt, &Options::default()).unwrap();
        let encrypted = encrypted_path(&file);
        let config = |cancel| DecryptConfig {
            password: Zeroizing::new(b"motdepasse".to_vec()),
            cancel,
            ..Default::default()
        };

        let cancel = Cancel::default();
        cancel.request();
        let result = Job::delete_encrypted(&encrypted, &file, &config(cancel));
        let message = Job::failure(&result.unwrap_err()).message;
        assert!(message.contains("est gardé"), "{message}");

        fs::write(&file, b"autre").unwrap();
        let delete = || Job::delete_encrypted(&encrypted, &file, &config(Cancel::default()));
        assert!(format!("{:#}", delete().unwrap_err()).contains("n'est pas supprimé"));
        fs::remove_file(&file).unwrap();
        assert!(delete().is_err());
        assert!(encrypted.exists());

        fs::write(&file, b"secret").unwrap();
        delete().unwrap();
        assert!(!encrypted.exists());
    }

    /// Même contenu, mais une autre option : ce n'est pas le fichier demandé.
    #[test]
    fn substituted_encrypted_file_keeps_the_original() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("a");
        fs::write(&file, b"secret").unwrap();
        let output = encrypted_path(&file);
        let asked = job(&file, Action::Encrypt, &shredding()).encrypt_config();
        let mut other = asked.clone();
        other.flags |= Flags::COMPRESSED;
        encrypt(&file, &output, &other, None).unwrap();
        assert!(Job::delete_source(&file, &output, &asked).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"secret");
        Job::delete_source(&file, &output, &other).unwrap();
        assert!(!file.exists());
    }

    /// Un autre programme bloque vraiment le dossier parent : Windows refuse alors aussi
    /// d'y renommer un élément.
    #[test]
    fn locked_parent_prevents_publication_and_keeps_the_encrypted_file() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const GENERIC_READ: u32 = 0x8000_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let tmp = TempDir::new().unwrap();
        let dir = sample(&tmp);
        run(&dir, Action::Encrypt, &Options::default()).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let encrypted = encrypted_path(&dir);

        let lock = fs::OpenOptions::new()
            .access_mode(GENERIC_READ)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(tmp.path())
            .unwrap();
        run(&encrypted, Action::Decrypt, &shredding()).unwrap_err();
        drop(lock);
        assert!(encrypted.exists() && !dir.exists());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn uncertain_result_keeps_the_encrypted_file() {
        use cryptfile::pipeline::decrypt;
        use cryptfile::pipeline::output::PublicationError;
        let tmp = TempDir::new().unwrap();
        let dir = sample(&tmp);
        run(&dir, Action::Encrypt, &Options::default()).unwrap();
        let (encrypted, output) = (encrypted_path(&dir), tmp.path().join("sortie"));
        let config = DecryptConfig {
            password: Zeroizing::new(b"motdepasse".to_vec()),
            ..Default::default()
        };
        // Même résultat complet dans les deux cas : seule la certitude change.
        decrypt(&encrypted, &output, &config, None).unwrap();
        let job = job(&encrypted, Action::Decrypt, &shredding());
        let uncertain = PublicationError::Uncertain {
            output: output.clone(),
            cause: std::io::Error::other("panne"),
        };
        let finish = |result| job.finish_decryption(&encrypted, &output, &config, result);
        let failure = Job::failure(&finish(Err(uncertain.into())).unwrap_err());
        assert!(!failure.harmless && failure.message.contains("est complet"));
        assert!(encrypted.exists());

        finish(Ok(0)).unwrap();
        assert!(!encrypted.exists() && output.join("x").exists());
    }
}
