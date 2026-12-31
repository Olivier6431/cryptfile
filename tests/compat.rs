//! Les fichiers créés par les versions précédentes restent déchiffrables.
//!
//! `tests/fixtures` contient des fichiers produits avant la nouvelle enveloppe
//! déniable et l'interdiction du mot de passe vide. Ne pas les régénérer.

use std::fs;
use std::path::{Path, PathBuf};

use cryptfile::pipeline::{
    DecryptConfig, EncryptConfig, Integrity, Unreadable, check_integrity, decrypt, encrypt,
};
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

/// Un fichier par option, créés avec les bibliothèques de chiffrement
/// antérieures à leur mise à jour (commit 7c4c570).
#[test]
fn v2_options_still_open() {
    let plain = config("motdepasse", vec![]);
    check("v2_paranoid.crypt", &plain);
    check("v2_reed_solomon.crypt", &plain);
    check("v2_compressed.crypt", &plain);
    check("v2_padded.crypt", &plain);

    let (first, second) = (fixture("legacy.key"), fixture("second.key"));
    check("v2_all.crypt", &config("motdepasse", vec![first.clone()]));
    // Sans l'option d'ordre, les keyfiles se donnent dans n'importe quel ordre.
    let both = config("motdepasse", vec![second.clone(), first.clone()]);
    check("v2_keyfiles.crypt", &both);
    check("v2_keyfiles_ordered.crypt", &both);

    let swapped = config("motdepasse", vec![first, second]);
    check("v2_keyfiles.crypt", &swapped);
    let tmp = TempDir::new().unwrap();
    let ordered = fixture("v2_keyfiles_ordered.crypt");
    assert!(decrypt(&ordered, &tmp.path().join("out"), &swapped, None).is_err());
}

#[test]
fn v2_archive_still_opens() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("dossier");
    let config = config("motdepasse", vec![]);
    decrypt(&fixture("v2_archive.crypt"), &out, &config, None).unwrap();
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), EXPECTED);
    assert_eq!(fs::read(out.join("sous/b.txt")).unwrap(), EXPECTED);
}

/// La vérification accepte les mêmes fichiers que le déchiffrement.
#[test]
fn v2_files_can_be_checked() {
    let plain = config("motdepasse", vec![]);
    let key = config("motdepasse", vec![fixture("legacy.key")]);
    for (name, config) in [
        ("v2_standard.crypt", &plain),
        ("v2_compressed.crypt", &plain),
        ("v2_padded.crypt", &plain),
        ("v2_archive.crypt", &plain),
        ("v2_all.crypt", &key),
    ] {
        let found = check_integrity(&fixture(name), config, None).unwrap();
        assert_eq!(found, Integrity::Intact, "{name}");
    }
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
    // Sans le fichier-clé, impossible de dire si le fichier est abîmé.
    let file = fixture("deniable_v2_keyfile.bin");
    let with_key = config("motdepasse", vec![fixture("legacy.key")]);
    let found = check_integrity(&file, &with_key, None).unwrap();
    assert_eq!(found, Integrity::Intact);
    let error = check_integrity(&file, &config("motdepasse", vec![]), None).unwrap_err();
    assert!(!error.is::<Unreadable>(), "{error:#}");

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
