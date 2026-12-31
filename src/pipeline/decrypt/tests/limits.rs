//! Un déchiffrement ne remplit jamais le disque, et ne laisse rien d'incomplet.

use super::*;
use crate::pipeline::encrypt::encrypt_dir;
use crate::util::is_cancelled;

const SIZE: usize = 5 << 20;

/// Un fichier et un dossier chiffrés, dont le contenu fait `SIZE` octets nuls.
fn encrypted(tmp: &TempDir, flags: Flags) -> [PathBuf; 2] {
    let (dir, file) = (tmp.path().join("d"), tmp.path().join("d").join("a"));
    let encrypted = [tmp.path().join("a.crypt"), tmp.path().join("d.crypt")];
    fs::create_dir(&dir).unwrap();
    fs::write(&file, vec![0; SIZE]).unwrap();
    encrypt(&file, &encrypted[0], &enc_cfg(flags), None).unwrap();
    encrypt_dir(&dir, &encrypted[1], &enc_cfg(flags), None).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    encrypted
}

fn limited(max_bytes: Option<u64>, min_free: Option<u64>) -> DecryptConfig {
    DecryptConfig {
        limits: RestoreLimits {
            max_bytes,
            min_free,
        },
        ..dec_cfg()
    }
}

#[test]
fn output_over_a_limit_is_stopped_and_removed() {
    for flags in [Flags::empty(), Flags::COMPRESSED] {
        let tmp = TempDir::new().unwrap();
        for path in encrypted(&tmp, flags) {
            let before = fs::read(&path).unwrap();
            for (config, expected) in [
                (limited(Some(SIZE as u64 / 2), None), "dépasse la limite"),
                (limited(None, Some(u64::MAX)), "Espace disque insuffisant"),
            ] {
                let error = decrypt(&path, &tmp.path().join("out"), &config, None).unwrap_err();
                assert!(format!("{error:#}").contains(expected), "{error:#}");
                // Seuls les deux fichiers chiffrés restent.
                assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 2);
                assert_eq!(fs::read(&path).unwrap(), before);
            }
        }
    }
}

#[test]
fn output_within_the_limits_is_complete() {
    for flags in [Flags::empty(), Flags::COMPRESSED] {
        let tmp = TempDir::new().unwrap();
        let config = limited(Some(SIZE as u64 + 100_000), Some(0));
        for (path, file) in encrypted(&tmp, flags).iter().zip(["out", "out2/a"]) {
            let out = tmp.path().join(file.split('/').next().unwrap());
            decrypt(path, &out, &config, None).unwrap();
            assert_eq!(fs::read(tmp.path().join(file)).unwrap().len(), SIZE);
        }
    }
}

/// Un dossier déjà présent garde ses fichiers, même si la limite est atteinte.
#[test]
fn existing_folder_is_kept_when_the_limit_is_reached() {
    let tmp = TempDir::new().unwrap();
    let [_, path] = encrypted(&tmp, Flags::COMPRESSED);
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();
    fs::write(out.join("important"), b"important").unwrap();
    let config = DecryptConfig {
        overwrite: true,
        ..limited(Some(1000), None)
    };
    let error = decrypt(&path, &out, &config, None).unwrap_err();
    assert!(error.to_string().contains("incomplète"), "{error:#}");
    assert_eq!(fs::read(out.join("important")).unwrap(), b"important");
}

/// L'annulation est reconnue à tous les moments, écriture comprise.
#[test]
fn cancelling_at_any_moment_leaves_nothing() {
    let tmp = TempDir::new().unwrap();
    for path in encrypted(&tmp, Flags::COMPRESSED) {
        for moment in 0.. {
            let config = DecryptConfig {
                cancel: crate::util::Cancel::after(moment),
                ..dec_cfg()
            };
            let out = tmp.path().join("out");
            let Err(error) = decrypt(&path, &out, &config, None) else {
                assert!(moment > 2);
                break;
            };
            assert!(is_cancelled(&error), "moment {moment} : {error:#}");
            assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 2);
        }
        let out = tmp.path().join("out");
        if out.is_dir() {
            fs::remove_dir_all(out).unwrap();
        } else {
            fs::remove_file(out).unwrap();
        }
    }
}
