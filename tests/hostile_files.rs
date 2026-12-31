//! Fichiers abîmés ou forgés : le déchiffrement échoue ou rend le contenu exact.
//!
//! Version rapide et reproductible du fuzzing décrit dans `technologie.md`,
//! lancée à chaque `cargo test`. Les modifications partent des fichiers témoins.

use std::fs;
use std::path::Path;

use cryptfile::format::header::{Flags, Header};
use cryptfile::pipeline::{DecryptConfig, decrypt};
use tempfile::TempDir;
use zeroize::Zeroizing;

const EXPECTED: &[u8] = b"contenu de reference v2";

fn fixture(name: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    fs::read(dir.join(name)).unwrap()
}

/// Déchiffre `file`. Vérifie qu'un échec ne laisse aucun fichier derrière lui.
fn opens(tmp: &TempDir, file: &[u8]) -> bool {
    let (input, output) = (tmp.path().join("in"), tmp.path().join("out"));
    fs::write(&input, file).unwrap();
    let config = DecryptConfig {
        password: Zeroizing::new(b"motdepasse".to_vec()),
        ..Default::default()
    };
    let opened = decrypt(&input, &output, &config, None).is_ok();
    if opened {
        assert_eq!(fs::read(&output).unwrap(), EXPECTED);
        fs::remove_file(&output).unwrap();
    }
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    opened
}

/// Longueur de l'en-tête sur le disque, réparable par Reed-Solomon.
fn header_len(file: &[u8]) -> usize {
    Header::read_from(&mut &file[..]).unwrap().encoded_size()
}

#[test]
fn every_truncation_is_refused() {
    let tmp = TempDir::new().unwrap();
    let file = fixture("v2_paranoid.crypt");
    for size in 0..file.len() {
        assert!(!opens(&tmp, &file[..size]), "tronqué à {size}");
    }
    assert!(opens(&tmp, &file));
}

#[test]
fn every_modified_byte_is_repaired_or_refused() {
    let tmp = TempDir::new().unwrap();
    for name in ["v2_paranoid.crypt", "v2_reed_solomon.crypt"] {
        let file = fixture(name);
        let header = header_len(&file);
        // Avec Reed-Solomon, tout est réparable, sauf le tag final.
        let repaired = match name {
            "v2_reed_solomon.crypt" => file.len() - 32,
            _ => header,
        };
        // L'identifiant reste intact : sinon, le déni plausible est essayé (1 Gio).
        for position in 9..file.len() {
            let mut modified = file.clone();
            modified[position] ^= 0x41;
            let expected = position < repaired;
            assert_eq!(opens(&tmp, &modified), expected, "{name} {position}");
        }
    }
}

/// Un attaquant peut recalculer la somme de contrôle, qui n'a pas de clé.
#[test]
fn every_forged_header_field_is_refused() {
    let tmp = TempDir::new().unwrap();
    let file = fixture("v2_paranoid.crypt");
    let original = Header::read_from(&mut &file[..]).unwrap();
    let body = &file[original.encoded_size()..];

    let mut forged: Vec<Header> = Flags::all()
        .iter()
        .map(|flag| Header {
            flags: original.flags ^ flag,
            ..original.clone()
        })
        .collect();
    let mut change = |edit: fn(&mut Header)| {
        let mut header = original.clone();
        edit(&mut header);
        forged.push(header);
    };
    change(|h| h.comment = "faux".into());
    change(|h| h.argon2_mem_kib += 8);
    change(|h| h.argon2_mem_kib = u32::MAX);
    change(|h| h.argon2_iter += 1);
    change(|h| h.argon2_iter = 0);
    change(|h| h.argon2_para = 0);
    change(|h| h.argon2_salt[0] ^= 1);
    change(|h| h.hkdf_salt[0] ^= 1);
    change(|h| h.xchacha_nonce[0] ^= 1);
    change(|h| h.aes_nonce[0] ^= 1);
    change(|h| h.key_hash[0] ^= 1);
    change(|h| h.keyfile_hash[0] ^= 1);

    for header in forged {
        let mut bytes = header.to_bytes_encoded().unwrap();
        bytes.extend_from_slice(body);
        assert!(!opens(&tmp, &bytes), "{header:?}");
    }
}
