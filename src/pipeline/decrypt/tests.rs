mod cancel;
mod corruption;
mod deniable;
mod durability;
mod heavy;
mod limits;
mod paths;
mod protection;
mod restore;

use std::fs::{self, File};
use std::io::BufReader;

use super::*;
use crate::crypto::kdf::KdfParams;
use crate::format::header::{Flags, MAGIC};
use crate::pipeline::encrypt::{EncryptConfig, encrypt};
use tempfile::TempDir;

const FAST_PARAMS: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 2,
    parallelism: 1,
};
const PASSWORD: &[u8] = b"super_secret_password";

/// Retourne un EncryptConfig minimal avec des paramètres de test rapides.
fn enc_cfg(flags: Flags) -> EncryptConfig {
    EncryptConfig {
        password: Zeroizing::new(PASSWORD.to_vec()),
        flags,
        kdf_params: FAST_PARAMS,
        ..Default::default()
    }
}

fn dec_cfg() -> DecryptConfig {
    DecryptConfig {
        password: Zeroizing::new(PASSWORD.to_vec()),
        ..Default::default()
    }
}

/// Chiffre `data`, déchiffre, retourne le plaintext récupéré.
fn roundtrip(data: &[u8], flags: Flags) -> Vec<u8> {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let encrypted = tmp.path().join("enc.crypt");
    let decrypted = tmp.path().join("dec");

    fs::write(&input, data).unwrap();
    encrypt(&input, &encrypted, &enc_cfg(flags), None).unwrap();
    // Rien à réparer dans un fichier intact.
    assert_eq!(
        decrypt(&encrypted, &decrypted, &dec_cfg(), None).unwrap(),
        0
    );
    fs::read(&decrypted).unwrap()
}

// ── Roundtrips ────────────────────────────────────────────────────────────

#[test]
fn roundtrip_standard() {
    let data = b"Hello, cryptfile! Roundtrip test.";
    assert_eq!(roundtrip(data, Flags::empty()), data);
}

#[test]
fn roundtrip_empty_file() {
    assert_eq!(roundtrip(b"", Flags::empty()), b"");
}

#[test]
fn roundtrip_large_data() {
    // 3 MiB = 3 chunks complets.
    let data: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    assert_eq!(roundtrip(&data, Flags::empty()), data);
}

#[test]
fn roundtrip_paranoid_mode() {
    let data = b"Paranoid encryption test.";
    assert_eq!(roundtrip(data, Flags::PARANOID), data);
}

#[test]
fn roundtrip_reed_solomon() {
    let data = b"Reed-Solomon enabled.";
    assert_eq!(roundtrip(data, Flags::REED_SOLOMON), data);
}

#[test]
fn roundtrip_compressed() {
    let data = vec![b'Z'; 50_000]; // Très compressible.
    assert_eq!(roundtrip(&data, Flags::COMPRESSED), data);
}

#[test]
fn roundtrip_paranoid_and_rs() {
    let data = b"All flags test.";
    assert_eq!(roundtrip(data, Flags::PARANOID | Flags::REED_SOLOMON), data);
}

// ── Dossiers (archive tar) ────────────────────────────────────────────────

fn make_sample_dir(root: &Path) -> PathBuf {
    let src = root.join("dossier");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("a.txt"), b"fichier A").unwrap();
    fs::write(src.join("sub").join("b.bin"), vec![7u8; 4096]).unwrap();
    src
}

#[test]
fn roundtrip_directory_archive() {
    let tmp = TempDir::new().unwrap();
    let src = make_sample_dir(tmp.path());
    let enc = tmp.path().join("dossier.crypt");
    let out = tmp.path().join("restaure");

    crate::pipeline::encrypt::encrypt_dir(&src, &enc, &enc_cfg(Flags::empty()), None).unwrap();
    decrypt(&enc, &out, &dec_cfg(), None).unwrap();

    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"fichier A");
    assert_eq!(
        fs::read(out.join("sub").join("b.bin")).unwrap(),
        vec![7u8; 4096]
    );
}

#[test]
fn roundtrip_directory_archive_compressed() {
    let tmp = TempDir::new().unwrap();
    let src = make_sample_dir(tmp.path());
    let enc = tmp.path().join("dossier.crypt");
    let out = tmp.path().join("restaure");

    crate::pipeline::encrypt::encrypt_dir(&src, &enc, &enc_cfg(Flags::COMPRESSED), None).unwrap();
    decrypt(&enc, &out, &dec_cfg(), None).unwrap();

    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"fichier A");
    assert_eq!(
        fs::read(out.join("sub").join("b.bin")).unwrap(),
        vec![7u8; 4096]
    );
}

#[test]
fn directory_archive_sets_archive_flag() {
    let tmp = TempDir::new().unwrap();
    let src = make_sample_dir(tmp.path());
    let enc = tmp.path().join("dossier.crypt");

    crate::pipeline::encrypt::encrypt_dir(&src, &enc, &enc_cfg(Flags::empty()), None).unwrap();

    let mut reader = BufReader::new(File::open(&enc).unwrap());
    let header = Header::read_from(&mut reader).unwrap();
    assert!(header.flags.contains(Flags::ARCHIVE));
}

// ── Padding de taille ─────────────────────────────────────────────────────

#[test]
fn roundtrip_padded() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    let data = b"contenu dont la taille doit rester secrete";
    fs::write(&input, data).unwrap();
    let mut cfg = enc_cfg(Flags::PADDED);
    cfg.flags = Flags::PADDED;
    encrypt(&input, &enc, &cfg, None).unwrap();
    decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
    assert_eq!(fs::read(&dec).unwrap(), data);
}

#[test]
fn roundtrip_padded_with_all_options() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&input, &data).unwrap();
    let cfg = enc_cfg(Flags::PADDED | Flags::REED_SOLOMON | Flags::COMPRESSED | Flags::PARANOID);
    encrypt(&input, &enc, &cfg, None).unwrap();
    decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
    assert_eq!(fs::read(&dec).unwrap(), data);
}

#[test]
fn padded_tampered_trailer_rejected() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"donnees").unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::PADDED), None).unwrap();

    // Fausser le trailer de padding → décalage de la section chunks → échec.
    let mut bytes = fs::read(&enc).unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 0xFF;
    fs::write(&enc, bytes).unwrap();
    assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());
    assert!(!dec.exists());
}

// ── Déni plausible ────────────────────────────────────────────────────────

#[test]
fn roundtrip_deniable() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.bin");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"contenu secret deniable").unwrap();
    let mut cfg = enc_cfg(Flags::empty());
    cfg.deniable = true;
    encrypt(&input, &enc, &cfg, None).unwrap();

    // Aucun magic : le fichier doit être indiscernable d'octets aléatoires.
    let bytes = fs::read(&enc).unwrap();
    assert_ne!(&bytes[..MAGIC.len()], &MAGIC[..]);

    // Détection automatique de l'enveloppe au déchiffrement.
    decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
    assert_eq!(fs::read(&dec).unwrap(), b"contenu secret deniable");
}

#[test]
fn deniable_wrong_password_rejected() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.bin");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"secret").unwrap();
    let mut cfg = enc_cfg(Flags::empty());
    cfg.deniable = true;
    encrypt(&input, &enc, &cfg, None).unwrap();

    let bad_cfg = DecryptConfig {
        password: Zeroizing::new(b"mauvais_mot_de_passe".to_vec()),
        ..Default::default()
    };
    assert!(decrypt(&enc, &dec, &bad_cfg, None).is_err());
    assert!(!dec.exists());
}
