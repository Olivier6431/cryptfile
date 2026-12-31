//! C13 : une sortie annoncée comme réussie est synchronisée, contenu et noms.

mod publication;
mod special;

use std::io::ErrorKind;

use super::*;
use crate::pipeline::encrypt::encrypt_dir;
use crate::pipeline::output::PublicationError;
use crate::pipeline::{CAN_DELETE_VERIFIED, verify_decrypted};
use crate::util::faults::{self, Point};
use crate::util::is_cancelled;

/// Un dossier chiffré, dont l'original sert de référence.
struct Sample {
    tmp: TempDir,
    dir: PathBuf,
    enc: PathBuf,
    out: PathBuf,
    /// Contenu du fichier chiffré, qui ne doit jamais changer.
    bytes: Vec<u8>,
}

impl Sample {
    /// Les noms finis par `/` sont des dossiers vides.
    fn new(names: &[&str]) -> Self {
        let tmp = TempDir::new().unwrap();
        let [dir, enc, out] = ["source", "d.crypt", "sortie"].map(|n| tmp.path().join(n));
        fs::create_dir(&dir).unwrap();
        for name in names {
            let path = dir.join(name);
            if name.ends_with('/') {
                fs::create_dir_all(path).unwrap();
            } else {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, name).unwrap();
            }
        }
        encrypt_dir(&dir, &enc, &enc_cfg(Flags::empty()), None).unwrap();
        let bytes = fs::read(&enc).unwrap();
        Self {
            tmp,
            dir,
            enc,
            out,
            bytes,
        }
    }

    /// Déchiffre, puis supprime le fichier chiffré si `delete`, comme la fenêtre.
    fn decrypt(&self, delete: bool) -> Result<()> {
        decrypt(&self.enc, &self.out, &dec_cfg(), None)?;
        if delete {
            verify_decrypted(&self.out, &self.enc, &dec_cfg())?.delete_encrypted()?;
        }
        Ok(())
    }

    fn assert_crypt_is_kept(&self) {
        assert_eq!(fs::read(&self.enc).unwrap(), self.bytes);
    }

    /// Rien n'est publié, et rien ne traîne.
    fn assert_not_published(&self) {
        self.assert_crypt_is_kept();
        assert!(!self.out.exists());
        assert_eq!(fs::read_dir(self.tmp.path()).unwrap().count(), 2);
    }

    fn assert_complete(&self, restored: &Path) {
        assert_eq!(tree(restored), tree(&self.dir));
    }
}

/// Chemins relatifs et contenus, dossiers compris.
fn tree(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let entries = walkdir::WalkDir::new(root).sort_by_file_name().into_iter();
    entries
        .map(|e| {
            let path = e.unwrap().into_path();
            let content = path.is_file().then(|| fs::read(&path).unwrap());
            (path.strip_prefix(root).unwrap().to_path_buf(), content)
        })
        .collect()
}

const NESTED: [&str; 5] = ["a", "s/b", "s/t/c", "s/t/u/d", "vide/creux/"];

#[test]
fn everything_is_synchronised_once_and_in_order() {
    let many: Vec<String> = (0..300).map(|i| format!("d{}/{i}", i % 7)).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for names in [
        &["seul"][..],
        &["a", "b", "c"],
        &[],
        &["vide/"],
        &NESTED,
        &many,
    ] {
        let sample = Sample::new(names);
        let _armed = faults::arm(&[]);
        sample.decrypt(false).unwrap();
        let log = faults::log();
        sample.assert_complete(&sample.out);

        // Contenu, puis dossiers, puis publication, puis nom définitif.
        let publish = log.iter().position(|(p, _)| *p == Point::Publish).unwrap();
        let (before, after) = log.split_at(publish);
        assert_eq!(
            after.last().unwrap(),
            &(Point::Parent, sample.tmp.path().to_path_buf())
        );
        let entries = tree(&sample.dir);
        let files = entries.iter().filter(|(_, content)| content.is_some());
        let expected = (files.clone().count(), entries.len() - files.count());
        let count = |point| before.iter().filter(|(p, _)| *p == point).count();
        assert_eq!((count(Point::File), count(Point::Folder)), expected);
        for (i, (point, folder)) in before.iter().enumerate() {
            let later = &before[i + 1..];
            assert!(later.iter().all(|(_, path)| path != folder), "deux fois");
            if *point == Point::Folder {
                assert!(later.iter().all(|(_, path)| !path.starts_with(folder)));
            }
        }
        sample.assert_crypt_is_kept();
    }
}

#[test]
fn unsynchronised_file_prevents_publication() {
    let sample = Sample::new(&["a", "b", "s/c", "s/d", "s/t/e"]);
    // Premier, intermédiaire et dernier fichier.
    for rank in [0, 2, 4] {
        for delete in [false, true] {
            let _armed = faults::arm(&[(Point::File, rank, ErrorKind::Other)]);
            let error = sample.decrypt(delete).unwrap_err();
            assert!(format!("{error:#}").contains("panne simulée"), "{error:#}");
            assert!(!error.is::<PublicationError>());
            sample.assert_not_published();
        }
    }
    // Le compte est exact : il n'y a pas de sixième fichier.
    let _armed = faults::arm(&[(Point::File, 5, ErrorKind::Other)]);
    sample.decrypt(false).unwrap();
}

#[test]
fn disk_error_on_a_folder_prevents_publication() {
    let sample = Sample::new(&NESTED);
    // `s/t/u`, `s/t`, `s`, `vide/creux`, `vide` et le dossier lui-même.
    for rank in 0..6 {
        let _armed = faults::arm(&[(Point::Folder, rank, ErrorKind::Other)]);
        let error = sample.decrypt(true).unwrap_err();
        assert!(!error.is::<PublicationError>(), "{error:#}");
        sample.assert_not_published();
    }
}

#[test]
fn cancelling_during_synchronisation_leaves_nothing() {
    let sample = Sample::new(&NESTED);
    let mut stopped = 0;
    for checks in 0.. {
        let _armed = faults::arm(&[]);
        let cancel = Cancel::after(checks);
        let config = DecryptConfig {
            cancel: cancel.clone(),
            ..dec_cfg()
        };
        let result = decrypt(&sample.enc, &sample.out, &config, None);
        if !cancel.is_requested() {
            result.unwrap();
            break;
        }
        assert!(is_cancelled(&result.unwrap_err()));
        sample.assert_not_published();
        stopped += usize::from(!faults::log().is_empty());
    }
    // Un arrêt possible entre chacun des neuf éléments.
    assert_eq!(stopped, 8);
    sample.assert_complete(&sample.out);
}

#[test]
fn successful_decryption_can_delete_the_encrypted_folder() {
    let sample = Sample::new(&NESTED);
    let _armed = faults::arm(&[]);
    let result = sample.decrypt(true);
    assert_eq!(result.is_ok(), CAN_DELETE_VERIFIED);
    assert_eq!(sample.enc.exists(), !CAN_DELETE_VERIFIED);
    sample.assert_complete(&sample.out);
}
