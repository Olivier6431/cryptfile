//! Les algorithmes utilisés donnent les résultats publiés par leurs auteurs ou
//! par le NIST.
//!
//! Chaque fichier de `tests/vectors` indique sa source. Les primitives sont
//! testées directement, puis les fonctions de cryptfile leur sont comparées.

use std::collections::HashMap;
use std::path::Path;

use aes_gcm::Aes256Gcm;
use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use cryptfile::crypto::cipher;
use cryptfile::crypto::kdf::{self, KdfParams};
use hkdf::SimpleHkdf;
use sha3::{Digest, Sha3_256};

/// Un vecteur : des champs `nom = valeur`, le plus souvent en hexadécimal.
struct Vector(HashMap<String, String>);

impl Vector {
    fn text(&self, name: &str) -> &str {
        &self.0[name]
    }

    fn number(&self, name: &str) -> u32 {
        self.text(name).parse().unwrap()
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        let hex = self.text(name);
        assert!(hex.len().is_multiple_of(2), "{name}");
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn array<const N: usize>(&self, name: &str) -> [u8; N] {
        self.bytes(name).try_into().unwrap()
    }
}

/// Lit `tests/vectors/<name>.txt` et vérifie le nombre de vecteurs attendu.
fn load(name: &str, count: usize) -> Vec<Vector> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(format!("{name}.txt"));
    let text = std::fs::read_to_string(path).unwrap().replace('\r', "");
    let vectors: Vec<_> = text
        .split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter(|l| !l.starts_with('#'))
                .map(|l| l.split_once('=').unwrap())
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect::<HashMap<_, _>>()
        })
        .filter(|fields| !fields.is_empty())
        .map(Vector)
        .collect();
    assert_eq!(vectors.len(), count, "{name}");
    vectors
}

/// Vérifie un algorithme AEAD, dans les deux sens.
fn check_aead<C: Aead + KeyInit>(name: &str, count: usize) {
    let mut rejected = 0;
    for v in load(name, count) {
        let source = v.text("source");
        let cipher = C::new_from_slice(&v.bytes("key")).unwrap();
        let nonce = v.bytes("nonce");
        let nonce = nonce.as_slice().try_into().unwrap();
        let (aad, plaintext) = (v.bytes("aad"), v.bytes("plaintext"));
        let sealed = [v.bytes("ciphertext"), v.bytes("tag")].concat();
        let (msg, aad) = (&sealed[..], &aad[..]);

        let opened = cipher.decrypt(nonce, Payload { msg, aad });
        if v.text("valid") == "1" {
            assert_eq!(opened.unwrap(), plaintext, "{source}");
            let msg = &plaintext[..];
            let result = cipher.encrypt(nonce, Payload { msg, aad }).unwrap();
            assert_eq!(result, sealed, "{source}");
        } else {
            assert!(opened.is_err(), "{source}");
            rejected += 1;
        }
    }
    assert!(rejected > 0, "aucun tag invalide testé");
}

#[test]
fn aes_256_gcm() {
    check_aead::<Aes256Gcm>("aes_256_gcm", 32);
}

#[test]
fn xchacha20_poly1305() {
    check_aead::<XChaCha20Poly1305>("xchacha20_poly1305", 30);
}

#[test]
fn xchacha20() {
    for v in load("xchacha20", 1) {
        let (key, nonce) = (v.array::<32>("key"), v.array::<24>("nonce"));
        let mut data = v.bytes("plaintext");
        XChaCha20::new(&key.into(), &nonce.into()).apply_keystream(&mut data);
        assert_eq!(data, v.bytes("ciphertext"));
    }
}

#[test]
fn argon2id() {
    for v in load("argon2id", 9) {
        let mut params = ParamsBuilder::new();
        params
            .m_cost(v.number("memory"))
            .t_cost(v.number("passes"))
            .p_cost(v.number("lanes"))
            .output_len(32)
            .data(AssociatedData::new(&v.bytes("data")).unwrap());
        let (secret, params) = (v.bytes("secret"), params.build().unwrap());
        let (id, version) = (Algorithm::Argon2id, Version::V0x13);
        let argon2 = Argon2::new_with_secret(&secret, id, version, params).unwrap();
        let mut tag = [0u8; 32];
        argon2
            .hash_password_into(&v.bytes("password"), &v.bytes("salt"), &mut tag)
            .unwrap();
        assert_eq!(
            tag,
            v.array("tag"),
            "{} {}",
            v.text("source"),
            v.number("memory")
        );
    }
}

#[test]
fn hkdf_sha3_256() {
    for v in load("hkdf_sha3_256", 8) {
        let expected = v.bytes("okm");
        let mut okm = vec![0u8; expected.len()];
        SimpleHkdf::<Sha3_256>::new(Some(&v.bytes("salt")), &v.bytes("ikm"))
            .expand(&v.bytes("info"), &mut okm)
            .unwrap();
        assert_eq!(okm, expected, "{}", v.text("source"));
    }
}

#[test]
fn sha3_256() {
    for v in load("sha3_256", 11) {
        let digest = Sha3_256::digest(v.bytes("message"));
        assert_eq!(digest[..], v.bytes("digest"), "{}", v.text("source"));
    }
}

#[test]
fn blake3() {
    let key = b"whats the Elvish word for friend";
    for v in load("blake3", 10) {
        let length = v.number("length");
        let input: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
        assert_eq!(blake3::hash(&input).as_bytes(), &v.array("hash"));
        let keyed = blake3::keyed_hash(key, &input);
        assert_eq!(keyed.as_bytes(), &v.array("keyed_hash"), "{length}");
    }
}

// ─── cryptfile appelle bien ces primitives ───────────────────────────────────

#[test]
fn cipher_functions_match_the_primitives() {
    let (key, aes_key) = ([1u8; 32], [2u8; 32]);
    let (nonce, aes_nonce) = ([3u8; 24], [4u8; 12]);
    let index = 0x0102_0304_0506_0708u64;
    // Le numéro de bloc est authentifié en little-endian.
    let aad = &[8, 7, 6, 5, 4, 3, 2, 1];
    let msg = b"contenu";

    let aes = Aes256Gcm::new(&aes_key.into())
        .encrypt(&aes_nonce.into(), Payload { msg, aad })
        .unwrap();
    let seal = |msg: &[u8]| {
        XChaCha20Poly1305::new(&key.into())
            .encrypt(&nonce.into(), Payload { msg, aad })
            .unwrap()
    };
    assert_eq!(
        cipher::aes_gcm_encrypt(&aes_key, &aes_nonce, index, msg).unwrap(),
        aes
    );
    assert_eq!(
        cipher::xchacha_encrypt(&key, &nonce, index, msg).unwrap(),
        seal(msg)
    );
    let cascade = cipher::paranoid_encrypt(&key, &nonce, &aes_key, &aes_nonce, index, msg);
    assert_eq!(cascade.unwrap(), seal(&aes));
}

#[test]
fn key_derivation_matches_the_primitives() {
    let params = KdfParams {
        memory_kib: 64,
        iterations: 3,
        parallelism: 2,
    };
    let master = kdf::derive_master_key(b"mot de passe", &[5; 32], &params).unwrap();
    let mut expected = [0u8; 32];
    let argon2_params = argon2::Params::new(64, 3, 2, Some(32)).unwrap();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params)
        .hash_password_into(b"mot de passe", &[5; 32], &mut expected)
        .unwrap();
    assert_eq!(master.0[..], expected);

    let subkeys = kdf::derive_subkeys(&master, &[6; 32]).unwrap();
    let mut okm = [0u8; 96];
    SimpleHkdf::<Sha3_256>::new(Some(&[6; 32]), &expected)
        .expand(b"cryptfile-v1-subkeys", &mut okm)
        .unwrap();
    assert_eq!(subkeys.chacha_key[..], okm[..32]);
    assert_eq!(subkeys.aes_key[..], okm[32..64]);
    assert_eq!(subkeys.mac_key[..], okm[64..]);
}
