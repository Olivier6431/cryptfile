//! Suppression arrêtée en chemin : le bilan doit être exact.
//!
//! Ces tests appellent la suppression elle-même, sans le refus propre à Linux et à
//! macOS : ses contrôles doivent aussi tenir là où aucun verrou n'aide.

use super::*;
use crate::pipeline::decrypt::decrypt;
use crate::pipeline::verify::verified::PartialDeletion;

const FILES: [&str; 4] = ["a", "b", "s/c", "s/t/d"];

/// Un dossier de quatre fichiers sur trois niveaux, et son fichier chiffré.
fn nested(tmp: &TempDir) -> (PathBuf, PathBuf) {
    let dir = tmp.path().join("dossier");
    fs::create_dir_all(dir.join("s").join("t")).unwrap();
    fs::create_dir(dir.join("vide")).unwrap();
    for name in FILES {
        fs::write(dir.join(name), name).unwrap();
    }
    let enc = tmp.path().join("d.crypt");
    encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();
    (dir, enc)
}

fn verified(dir: &Path, enc: &Path) -> Verified {
    verify_encrypted(dir, enc, &config(Flags::empty())).unwrap()
}

fn existing(dir: &Path) -> Vec<PathBuf> {
    let files = FILES.map(|name| dir.join(Path::new(name)));
    files.into_iter().filter(|f| f.exists()).collect()
}

fn sorted(paths: &[PathBuf]) -> Vec<PathBuf> {
    // Même écriture des séparateurs partout.
    let mut paths: Vec<PathBuf> = paths.iter().map(|p| p.components().collect()).collect();
    paths.sort();
    paths
}

/// Contrôle le bilan avec ce qui se trouve vraiment sur le disque.
fn check_report(error: &anyhow::Error, dir: &Path, enc: &Path) -> (usize, usize) {
    let report = error.downcast_ref::<PartialDeletion>().unwrap();
    let damaged = report.damaged.iter().cloned();
    let left: Vec<PathBuf> = report.kept.iter().cloned().chain(damaged).collect();
    assert_eq!(sorted(&left), sorted(&existing(dir)), "{error:#}");
    assert!(report.deleted.iter().all(|f| !f.exists()));
    assert!(format!("{error:#}").contains("Suppression incomplète"));
    // Rien n'est perdu : le fichier chiffré restitue tout.
    let out = dir.with_extension("restitue");
    let decryption = DecryptConfig {
        password: config(Flags::empty()).password,
        ..Default::default()
    };
    decrypt(enc, &out, &decryption, None).unwrap();
    for name in FILES {
        assert_eq!(fs::read(out.join(name)).unwrap(), name.as_bytes());
    }
    (report.deleted.len(), report.kept.len())
}

#[test]
fn interrupted_deletion_lists_exactly_what_was_deleted_and_kept() {
    let tmp = TempDir::new().unwrap();
    let (dir, enc) = nested(&tmp);
    // Après une première suppression, les fichiers restants reçoivent un second nom.
    let error = verified(&dir, &enc)
        .destroy_source(|deleted| {
            if deleted == 1 {
                for (i, file) in existing(&dir).iter().enumerate() {
                    fs::hard_link(file, tmp.path().join(format!("nom{i}"))).unwrap();
                }
            }
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("plusieurs noms"), "{error:#}");
    assert_eq!(check_report(&error, &dir, &enc), (1, 3));
    for i in 0..3 {
        assert!(
            !fs::read(tmp.path().join(format!("nom{i}")))
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn whole_tree_with_empty_folders_is_deleted() {
    let tmp = TempDir::new().unwrap();
    let (dir, enc) = nested(&tmp);
    verified(&dir, &enc).destroy_source(|_| {}).unwrap();
    assert!(!dir.exists() && enc.exists());
}

#[test]
fn empty_elements_are_verified_and_deleted() {
    let tmp = TempDir::new().unwrap();
    let (file, dir) = (tmp.path().join("fichier"), tmp.path().join("dossier"));
    fs::write(&file, b"").unwrap();
    fs::create_dir(&dir).unwrap();
    let enc = tmp.path().join("enc");
    for deniable in [false, true] {
        for source in [&file, &dir] {
            let config = EncryptConfig {
                deniable,
                ..config(Flags::empty())
            };
            if source.is_dir() {
                encrypt_dir(source, &enc, &config, None).unwrap();
            } else {
                encrypt(source, &enc, &config, None).unwrap();
            }
            let deletion = verify_encrypted(source, &enc, &config).unwrap();
            deletion.destroy_source(|_| {}).unwrap();
            assert!(!source.exists());
            let decryption = DecryptConfig {
                password: config.password.clone(),
                ..Default::default()
            };
            decrypt(&enc, source, &decryption, None).unwrap();
            verify_decrypted(source, &enc, &decryption).unwrap();
            fs::remove_file(&enc).unwrap();
        }
    }
    assert_eq!(fs::read(&file).unwrap(), b"");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn renamed_missing_or_added_files_are_refused_before_any_deletion() {
    let changes: [fn(&Path); 3] = [
        |dir| fs::rename(dir.join("a"), dir.join("z")).unwrap(),
        |dir| fs::remove_file(dir.join("a")).unwrap(),
        |dir| fs::write(dir.join("s").join("nouveau"), b"n").unwrap(),
    ];
    for change in changes {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = nested(&tmp);
        change(&dir);
        let count = walkdir::WalkDir::new(&dir).into_iter().count();
        assert!(verify_encrypted(&dir, &enc, &config(Flags::empty())).is_err());
        assert_eq!(walkdir::WalkDir::new(&dir).into_iter().count(), count);
    }
}

#[test]
fn long_report_is_shortened_but_counts_everything() {
    let report = PartialDeletion {
        deleted: (0..50).map(|i| format!("f{i}").into()).collect(),
        kept: vec!["g".into()],
        damaged: None,
    };
    let text = report.to_string();
    assert!(text.contains("Supprimés (50)") && text.contains("et 30 autres"));
    assert!(text.contains("Gardés (1) :\n- g") && !text.contains("abîmé"));
}

/// Sans verrou, un fichier ou le résultat peut disparaître en cours de route.
#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn files_gone_meanwhile_are_not_reported_as_kept() {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = nested(&tmp);
        let error = verified(&dir, &enc)
            .destroy_source(|deleted| {
                if deleted == 1 {
                    fs::remove_file(&existing(&dir)[0]).unwrap();
                }
            })
            .unwrap_err();
        assert!(format!("{error:#}").contains("disparu"), "{error:#}");
        check_report(&error, &dir, &enc);
    }

    #[test]
    fn nothing_more_is_deleted_once_the_encrypted_file_changed() {
        for moment in [0, 2] {
            let tmp = TempDir::new().unwrap();
            let (dir, enc) = nested(&tmp);
            let aside = tmp.path().join("deplace");
            let error = verified(&dir, &enc)
                .destroy_source(|deleted| {
                    if deleted == moment {
                        fs::rename(&enc, &aside).unwrap();
                        fs::write(&enc, b"sans valeur").unwrap();
                    }
                })
                .unwrap_err();
            assert!(format!("{error:#}").contains("remplacé"), "{error:#}");
            assert_eq!(check_report(&error, &dir, &aside).0, moment);
        }
    }

    #[test]
    fn refused_permission_is_reported() {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = nested(&tmp);
        let folders = [dir.join("s").join("t"), dir.join("s"), dir.clone()];
        let allow = |mode| {
            for folder in &folders {
                fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        let deletion = verified(&dir, &enc);
        allow(0o555);
        let error = deletion.destroy_source(|_| {}).unwrap_err();
        allow(0o755);
        let report = error.downcast_ref::<PartialDeletion>().unwrap();
        assert!(report.damaged.is_some() && report.deleted.is_empty());
        check_report(&error, &dir, &enc);
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::util::locked_file::SYNC_FAILS;
    use std::os::windows::fs::OpenOptionsExt;

    /// Un autre programme lit un fichier, et empêche de le supprimer.
    #[test]
    fn file_blocked_by_another_program_is_reported() {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = nested(&tmp);
        /// Lecture et écriture partagées, mais pas la suppression.
        const NO_DELETION: u32 = 3;
        let deletion = verified(&dir, &enc);
        let readers: Vec<_> = existing(&dir)
            .iter()
            .map(|file| {
                let mut options = fs::OpenOptions::new();
                let options = options.read(true).share_mode(NO_DELETION);
                options.open(file).unwrap()
            })
            .collect();
        let error = deletion.delete_source().unwrap_err();
        drop(readers);
        let report = error.downcast_ref::<PartialDeletion>().unwrap();
        assert!(report.damaged.is_some() && report.deleted.is_empty());
        assert_eq!(check_report(&error, &dir, &enc), (0, 3));
    }

    #[test]
    fn nothing_is_deleted_if_the_kept_version_cannot_be_synchronised() {
        let tmp = TempDir::new().unwrap();
        let (dir, enc) = nested(&tmp);
        let decryption = DecryptConfig {
            password: config(Flags::empty()).password,
            ..Default::default()
        };
        let sources = verified(&dir, &enc);
        SYNC_FAILS.set(true);
        let result = sources.delete_source();
        SYNC_FAILS.set(false);
        assert!(format!("{:#}", result.unwrap_err()).contains("Synchronisation"));
        assert_eq!(existing(&dir).len(), 4);

        let encrypted = verify_decrypted(&dir, &enc, &decryption).unwrap();
        SYNC_FAILS.set(true);
        let result = encrypted.delete_encrypted();
        SYNC_FAILS.set(false);
        assert!(result.is_err() && enc.exists());
    }
}
