//! Les fichiers créés par les versions précédentes restent déchiffrables.
//!
//! `tests/fixtures` contient des fichiers produits avant la nouvelle enveloppe
//! déniable et l'interdiction du mot de passe vide. Ne pas les régénérer.

use std::fs;
use std::path::{Path, PathBuf};

use cryptfile::pipeline::{DecryptConfig, EncryptConfig, decrypt, encrypt};
use tempfile::TempDir;
use zeroize::Zeroizing;

const EXPECTED: &[u8] = b"contenu de reference v2";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn config(password: &str, keyfiles: Vec<PathBuf>) -> DecryptConfig {
    let password = Zeroizing::new(password.as_bytes().to_vec());
    DecryptConfig {
        password,
        keyfiles,
        ..Default::default()
    }
}

fn check(name: &str, config: &DecryptConfig) {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    decrypt(&fixture(name), &out, config, None).unwrap();
    assert_eq!(fs::read(&out).unwrap(), EXPECTED, "{name}");
}

#[test]
fn v2_files_still_open() {
    check("v2_standard.crypt", &config("motdepasse", vec![]));
    check("v2_vide.crypt", &config("", vec![]));
}

// Enveloppe déniable : chaque essai alloue 1 Gio (vrais réglages). Deux tests
// seulement, pour aller plus vite en parallèle sans saturer la mémoire.

#[test]
fn deniable_old_format_opens() {
    check("deniable_v1.bin", &config("motdepasse", vec![]));
    check(
        "deniable_v1_keyfile.bin",
        &config("motdepasse", vec![fixture("legacy.key")]),
    );
}

#[test]
fn deniable_current_format_opens() {
    check(
        "deniable_v2_keyfile.bin",
        &config("motdepasse", vec![fixture("legacy.key")]),
    );

    let tmp = TempDir::new().unwrap();
    let (input, enc, out) = (
        tmp.path().join("a"),
        tmp.path().join("b"),
        tmp.path().join("c"),
    );
    fs::write(&input, EXPECTED).unwrap();
    let cfg = EncryptConfig {
        password: Zeroizing::new(b"motdepasse".to_vec()),
        deniable: true,
        ..Default::default()
    };
    encrypt(&input, &enc, &cfg, None).unwrap();
    decrypt(&enc, &out, &config("motdepasse", vec![]), None).unwrap();
    assert_eq!(fs::read(&out).unwrap(), EXPECTED);
}
