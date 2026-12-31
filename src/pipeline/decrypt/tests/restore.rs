//! Vérification avant déchiffrement, et aucune copie en clair hors de la sortie.

use super::super::restore::{restore_dir, restore_file};
use super::*;
use crate::pipeline::encrypt::{encrypt_dir, encrypt_stream};
use crate::pipeline::output::{CREATED, OVERWRITTEN};
use crate::util::locked_file::SYNC_FAILS;

/// Déchiffre et retourne aussi le nombre de fichiers temporaires créés.
fn decrypt_counting(input: &Path, output: &Path) -> (Result<usize>, usize) {
    CREATED.set(0);
    let result = decrypt(input, output, &dec_cfg(), None);
    (result, CREATED.get())
}

fn tar_with(name: &str, content: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    builder.append_data(&mut header, name, content).unwrap();
    builder.into_inner().unwrap()
}

#[test]
fn no_plaintext_copy_besides_the_output() {
    for compression in [Flags::empty(), Flags::COMPRESSED] {
        for deniable in [false, true] {
            let tmp = TempDir::new().unwrap();
            let dir = make_sample_dir(tmp.path());
            let (enc, out) = (tmp.path().join("enc"), tmp.path().join("out"));
            let cfg = EncryptConfig {
                deniable,
                overwrite: true,
                ..enc_cfg(compression)
            };
            encrypt_dir(&dir, &enc, &cfg, None).unwrap();
            let (result, temporaries) = decrypt_counting(&enc, &out);
            result.unwrap();
            assert_eq!(temporaries, 0, "dossier : extraction directe");
            assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"fichier A");

            // Fichier : le seul temporaire est la sortie, renommée à la fin.
            encrypt(&dir.join("a.txt"), &enc, &cfg, None).unwrap();
            let (result, temporaries) = decrypt_counting(&enc, &tmp.path().join("a"));
            result.unwrap();
            assert_eq!(temporaries, 1);
        }
    }
}

#[test]
fn nothing_is_written_before_the_whole_file_is_authenticated() {
    for flags in [Flags::empty(), Flags::COMPRESSED, Flags::ARCHIVE] {
        let tmp = TempDir::new().unwrap();
        let (enc, out) = (tmp.path().join("enc"), tmp.path().join("out"));
        let content = tar_with("a.txt", b"contenu");
        encrypt_stream(&mut &content[..], &enc, &enc_cfg(flags), None).unwrap();
        let mut bytes = fs::read(&enc).unwrap();
        *bytes.last_mut().unwrap() ^= 1; // Seul le MAC global est faux.
        fs::write(&enc, bytes).unwrap();

        let (result, temporaries) = decrypt_counting(&enc, &out);
        assert!(format!("{:#}", result.unwrap_err()).contains("Tag d'authentification"));
        assert_eq!(temporaries, 0);
        assert!(!out.exists());
    }
}

#[test]
fn failed_extraction_removes_only_a_directory_it_created() {
    let tmp = TempDir::new().unwrap();
    let (enc, out) = (tmp.path().join("enc"), tmp.path().join("out"));
    // Un fichier valide, puis une entrée illisible : l'échec est tardif.
    let mut content = tar_with("a.txt", b"contenu");
    content.truncate(1024);
    content.extend_from_slice(&[b'x'; 1024]);
    encrypt_stream(&mut &content[..], &enc, &enc_cfg(Flags::ARCHIVE), None).unwrap();

    assert!(decrypt(&enc, &out, &dec_cfg(), None).is_err());
    assert!(!out.exists());

    fs::create_dir(&out).unwrap();
    fs::write(out.join("autre.txt"), b"a garder").unwrap();
    let cfg = DecryptConfig {
        overwrite: true,
        ..dec_cfg()
    };
    let error = decrypt(&enc, &out, &cfg, None).unwrap_err();
    assert!(error.to_string().contains("incomplète"));
    assert_eq!(fs::read(out.join("autre.txt")).unwrap(), b"a garder");
}

/// Le fichier peut changer entre les deux lectures : la seconde revérifie tout,
/// même quand l'archive se termine avant l'endroit modifié.
#[test]
fn second_read_checks_the_global_mac_again() {
    let content = tar_with("a.txt", b"contenu");
    for compression in [Flags::empty(), Flags::COMPRESSED] {
        let tmp = TempDir::new().unwrap();
        let (enc, out) = (tmp.path().join("enc"), tmp.path().join("out"));
        let flags = Flags::ARCHIVE | compression;
        encrypt_stream(&mut &content[..], &enc, &enc_cfg(flags), None).unwrap();
        let mut bytes = fs::read(&enc).unwrap();
        *bytes.last_mut().unwrap() ^= 1;

        let size = bytes.len() as u64;
        let mut reader = &bytes[..];
        let (header, chunks_len, _) = read_header(&mut reader, size).unwrap();
        let subkeys = derive_subkeys(&header, &dec_cfg()).unwrap();
        let read = || {
            PlainReader::new(reader, chunks_len, &header, &subkeys, Progress::default()).unwrap()
        };
        let compressed = !compression.is_empty();
        let config = dec_cfg();
        let budget = || Budget::new(&out, &config.limits, &config.cancel);
        assert!(restore_dir(read(), compressed, &out, false, budget()).is_err());
        assert!(!out.exists());
        assert!(restore_file(read(), compressed, &out, false, budget()).is_err());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }
}

/// Lecteur qui échoue après avoir rendu un peu de contenu.
struct Failing(usize);

impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.min(buf.len());
        if n == 0 {
            return Err(std::io::Error::other("panne"));
        }
        buf[..n].fill(b'a');
        self.0 -= n;
        Ok(n)
    }
}

#[test]
fn only_clear_output_is_overwritten_after_a_failure() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    let config = dec_cfg();
    let budget = Budget::new(&out, &config.limits, &config.cancel);
    OVERWRITTEN.set(0);
    restore_file(Failing(100_000), false, &out, false, budget).unwrap_err();
    assert_eq!(OVERWRITTEN.get(), 1);

    let cfg = enc_cfg(Flags::empty());
    encrypt_stream(&mut Failing(3_000_000), &out, &cfg, None).unwrap_err();
    assert_eq!(OVERWRITTEN.get(), 1, "contenu chiffré : rien à écraser");
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
}

/// Un fichier n'est publié qu'après une synchronisation réussie.
#[test]
fn no_file_is_published_if_it_cannot_be_synchronised() {
    let tmp = TempDir::new().unwrap();
    let dir = make_sample_dir(tmp.path());
    let (enc, out) = (tmp.path().join("enc"), tmp.path().join("out"));
    let source = dir.join("a.txt");
    for deniable in [false, true] {
        let cfg = EncryptConfig {
            deniable,
            ..enc_cfg(Flags::empty())
        };
        SYNC_FAILS.set(true);
        let results = [
            encrypt(&source, &enc, &cfg, None),
            encrypt_dir(&dir, &enc, &cfg, None),
        ];
        SYNC_FAILS.set(false);
        for result in results {
            assert!(format!("{:#}", result.unwrap_err()).contains("Synchronisation"));
        }
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    encrypt(&source, &enc, &enc_cfg(Flags::empty()), None).unwrap();
    SYNC_FAILS.set(true);
    let result = decrypt(&enc, &out, &dec_cfg(), None);
    SYNC_FAILS.set(false);
    assert!(format!("{:#}", result.unwrap_err()).contains("Synchronisation"));
    assert!(enc.exists() && !out.exists());
}
