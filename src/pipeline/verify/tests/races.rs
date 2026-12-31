//! Un autre thread agit pendant la vérification, à chaque moment possible.
//!
//! La vérification l'appelle à chacun de ses contrôles et attend qu'il ait fini :
//! aucun délai n'intervient. L'ordre entre lecture et déchiffrement d'un dossier
//! varie, mais la règle vérifiée doit tenir dans tous les cas.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use super::*;
use crate::pipeline::decrypt::decrypt;
use crate::util::Cancel;

const NEW: &[u8] = b"nouvelle version, jamais chiffree";

/// Action d'un autre programme. Retourne vrai si elle a réussi.
type Intrusion = fn(&Path, &Path) -> bool;

fn edit(dir: &Path, _: &Path) -> bool {
    fs::write(dir.join("a.txt"), NEW).is_ok()
}

fn replace(dir: &Path, _: &Path) -> bool {
    let new = dir.with_extension("nouveau");
    fs::write(&new, NEW).unwrap();
    fs::rename(&new, dir.join("a.txt")).is_ok()
}

fn add(dir: &Path, _: &Path) -> bool {
    fs::write(dir.join("ajout"), NEW).is_ok()
}

fn ruin(_: &Path, enc: &Path) -> bool {
    fs::remove_file(enc).is_ok() && fs::write(enc, b"sans valeur").is_ok()
}

/// Lance `intrusion` au contrôle numéro `moment`, dans un autre thread.
fn intruding(intrusion: Intrusion, moment: usize, dir: &Path, enc: &Path) -> (Cancel, Outcome) {
    let (ask, asked) = mpsc::channel::<()>();
    let (tell, told) = mpsc::channel::<bool>();
    let (dir, enc) = (dir.to_path_buf(), enc.to_path_buf());
    std::thread::spawn(move || {
        if asked.recv().is_ok() {
            tell.send(intrusion(&dir, &enc)).unwrap();
        }
    });
    let outcome = Outcome::default();
    let (seen, channels) = (AtomicUsize::new(0), Mutex::new((ask, told)));
    let recorded = outcome.clone();
    let cancel = Cancel::probing(move || {
        if seen.fetch_add(1, Ordering::SeqCst) == moment {
            let channels = channels.lock().unwrap();
            channels.0.send(()).unwrap();
            // Attend la fin de l'action.
            *recorded.0.lock().unwrap() = Some(channels.1.recv().unwrap());
        }
    });
    (cancel, outcome)
}

/// `None` tant que l'action n'a pas été tentée, puis son succès.
#[derive(Clone, Default)]
struct Outcome(Arc<Mutex<Option<bool>>>);

fn new_version_exists(dir: &Path) -> bool {
    ["a.txt", "ajout"]
        .iter()
        .any(|name| fs::read(dir.join(name)).is_ok_and(|content| content == NEW))
}

/// Joue `intrusion` à chaque moment, puis demande la suppression de l'original.
///
/// Retourne le nombre de fois où l'action a été bloquée. `writes_new` : l'action crée
/// une nouvelle version, qui doit survivre.
fn never_loses_data(intrusion: Intrusion, writes_new: bool) -> usize {
    let mut blocked = 0;
    for moment in 0..10_000 {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("d");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("a.txt"), b"ancienne").unwrap();
        fs::write(dir.join("z.txt"), b"autre").unwrap();
        let enc = tmp.path().join("d.crypt");
        encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();

        let (cancel, outcome) = intruding(intrusion, moment, &dir, &enc);
        let config = EncryptConfig {
            cancel,
            ..config(Flags::empty())
        };
        let deleted = verify_encrypted(&dir, &enc, &config).and_then(Verified::delete_source);
        let Some(succeeded) = *outcome.0.lock().unwrap() else {
            assert!(moment > 1, "aucun moment essayé");
            return blocked;
        };
        blocked += usize::from(!succeeded);

        if deleted.is_ok() || !dir.join("z.txt").exists() {
            // Des originaux ont disparu : le fichier chiffré doit les restituer.
            let out = tmp.path().join("restitue");
            let decryption = DecryptConfig {
                password: config.password.clone(),
                ..Default::default()
            };
            decrypt(&enc, &out, &decryption, None).unwrap();
            assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"ancienne");
            assert_eq!(fs::read(out.join("z.txt")).unwrap(), b"autre");
        }
        if succeeded && writes_new {
            assert!(new_version_exists(&dir), "perdue au moment {moment}");
        }
    }
    panic!("la vérification ne se termine pas");
}

/// Sous Windows, le verrou doit avoir servi au moins une fois.
fn assert_blocked(blocked: usize) {
    assert!(!cfg!(windows) || blocked > 0);
}

#[test]
fn edited_original_is_never_lost() {
    assert_blocked(never_loses_data(edit, true));
}

#[test]
fn replaced_original_is_never_lost() {
    assert_blocked(never_loses_data(replace, true));
}

#[test]
fn added_file_is_never_lost() {
    never_loses_data(add, true);
}

#[test]
fn originals_survive_a_ruined_encrypted_file() {
    assert_blocked(never_loses_data(ruin, false));
}
