//! Annulation à chaque étape possible : rien d'incomplet ne doit rester.

use super::*;
use crate::pipeline::encrypt::encrypt_dir;
use crate::pipeline::{verify_decrypted, verify_encrypted};
use crate::util::{Cancel, is_cancelled};

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Annule `run` à chacun de ses contrôles, puis le laisse finir.
fn cancel_everywhere(dir: &Path, run: impl Fn(Cancel) -> Result<()>) {
    let before = names(dir);
    for checks in 0..10_000 {
        let cancel = Cancel::after(checks);
        let result = run(cancel.clone());
        if !cancel.is_requested() {
            result.unwrap();
            assert!(checks > 1, "aucun point d'arrêt en cours d'opération");
            return;
        }
        assert!(is_cancelled(&result.unwrap_err()));
        assert_eq!(names(dir), before, "après {checks} contrôles");
    }
    panic!("l'opération ne se termine pas");
}

#[test]
fn cancelling_a_file_leaves_nothing_behind() {
    for flags in [Flags::empty(), Flags::COMPRESSED] {
        let tmp = TempDir::new().unwrap();
        let [plain, enc, out] = ["plain", "enc", "out"].map(|n| tmp.path().join(n));
        let data = vec![7u8; 2 * 1024 * 1024 + 5];
        fs::write(&plain, &data).unwrap();

        let encryption = |cancel| EncryptConfig {
            cancel,
            ..enc_cfg(flags)
        };
        cancel_everywhere(tmp.path(), |c| encrypt(&plain, &enc, &encryption(c), None));
        cancel_everywhere(tmp.path(), |c| {
            verify_encrypted(&plain, &enc, &encryption(c)).map(drop)
        });
        cancel_everywhere(tmp.path(), |cancel| {
            let config = DecryptConfig {
                cancel,
                ..dec_cfg()
            };
            decrypt(&enc, &out, &config, None).map(drop)
        });
        assert_eq!(fs::read(&out).unwrap(), data);
        cancel_everywhere(tmp.path(), |cancel| {
            let config = DecryptConfig {
                cancel,
                ..dec_cfg()
            };
            verify_decrypted(&out, &enc, &config).map(drop)
        });
    }
}

#[test]
fn cancelling_a_folder_leaves_nothing_behind() {
    let tmp = TempDir::new().unwrap();
    let dir = make_sample_dir(tmp.path());
    // Plusieurs blocs : l'extraction peut être interrompue après son début.
    fs::write(dir.join("gros"), vec![7u8; 2 * 1024 * 1024]).unwrap();
    let (enc, out) = (tmp.path().join("enc"), tmp.path().join("out"));
    let encryption = |cancel| EncryptConfig {
        cancel,
        ..enc_cfg(Flags::empty())
    };

    // Le flux du dossier donne beaucoup de contrôles : on n'en essaie que
    // quelques-uns pour le chiffrement. Sous Linux, un pipe livre jusqu'à 64 Kio
    // par lecture, soit au moins 32 contrôles pour 2 Mio.
    let before = names(tmp.path());
    for checks in [0, 1, 10, 30] {
        let config = encryption(Cancel::after(checks));
        let result = encrypt_dir(&dir, &enc, &config, None);
        assert!(is_cancelled(&result.unwrap_err()));
        assert_eq!(names(tmp.path()), before);
    }
    encrypt_dir(&dir, &enc, &encryption(Cancel::default()), None).unwrap();

    let config = encryption(Cancel::after(1));
    assert!(verify_encrypted(&dir, &enc, &config).is_err());
    cancel_everywhere(tmp.path(), |cancel| {
        let config = DecryptConfig {
            cancel,
            ..dec_cfg()
        };
        decrypt(&enc, &out, &config, None).map(drop)
    });
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"fichier A");
}
