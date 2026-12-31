use super::*;

const KEY_32: [u8; 32] = [0x42u8; 32];
const NONCE_24: [u8; 24] = [0x13u8; 24];
const NONCE_12: [u8; 12] = [0x37u8; 12];
const PLAINTEXT: &[u8] = b"Bonjour, c'est un test de chiffrement cryptfile!";

// ── XChaCha20-Poly1305 ────────────────────────────────────────────────────

#[test]
fn xchacha_roundtrip() {
    let ct = xchacha_encrypt(&KEY_32, &NONCE_24, 0, PLAINTEXT).unwrap();
    let pt = xchacha_decrypt(&KEY_32, &NONCE_24, 0, &ct).unwrap();
    assert_eq!(pt, PLAINTEXT);
}

#[test]
fn xchacha_ciphertext_longer_than_plaintext() {
    let ct = xchacha_encrypt(&KEY_32, &NONCE_24, 0, PLAINTEXT).unwrap();
    assert_eq!(ct.len(), PLAINTEXT.len() + AEAD_TAG_SIZE);
}

#[test]
fn xchacha_different_chunk_index_gives_different_ciphertext() {
    let ct0 = xchacha_encrypt(&KEY_32, &NONCE_24, 0, PLAINTEXT).unwrap();
    let ct1 = xchacha_encrypt(&KEY_32, &NONCE_24, 1, PLAINTEXT).unwrap();
    // Même clé, même nonce, même plaintext → AAD différent → ciphertext différent.
    assert_ne!(ct0, ct1);
}

#[test]
fn xchacha_wrong_chunk_index_on_decrypt_fails() {
    let ct = xchacha_encrypt(&KEY_32, &NONCE_24, 5, PLAINTEXT).unwrap();
    // Déchiffrer avec un index différent doit échouer (AAD différent).
    assert!(xchacha_decrypt(&KEY_32, &NONCE_24, 0, &ct).is_err());
}

#[test]
fn xchacha_tampered_ciphertext_fails() {
    let mut ct = xchacha_encrypt(&KEY_32, &NONCE_24, 0, PLAINTEXT).unwrap();
    ct[0] ^= 0xFF; // Corruption d'un byte.
    assert!(xchacha_decrypt(&KEY_32, &NONCE_24, 0, &ct).is_err());
}

// ── AES-256-GCM ───────────────────────────────────────────────────────────

#[test]
fn aes_gcm_roundtrip() {
    let ct = aes_gcm_encrypt(&KEY_32, &NONCE_12, 0, PLAINTEXT).unwrap();
    let pt = aes_gcm_decrypt(&KEY_32, &NONCE_12, 0, &ct).unwrap();
    assert_eq!(pt, PLAINTEXT);
}

#[test]
fn aes_gcm_tampered_ciphertext_fails() {
    let mut ct = aes_gcm_encrypt(&KEY_32, &NONCE_12, 0, PLAINTEXT).unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 0x01;
    assert!(aes_gcm_decrypt(&KEY_32, &NONCE_12, 0, &ct).is_err());
}

// ── Cascade paranoïaque ───────────────────────────────────────────────────

#[test]
fn paranoid_roundtrip() {
    let aes_key = [0x55u8; 32];
    let ct = paranoid_encrypt(&KEY_32, &NONCE_24, &aes_key, &NONCE_12, 0, PLAINTEXT).unwrap();
    let pt = paranoid_decrypt(&KEY_32, &NONCE_24, &aes_key, &NONCE_12, 0, &ct).unwrap();
    assert_eq!(pt, PLAINTEXT);
}

#[test]
fn paranoid_ciphertext_differs_from_standard() {
    let aes_key = [0x55u8; 32];
    let std_ct = xchacha_encrypt(&KEY_32, &NONCE_24, 0, PLAINTEXT).unwrap();
    let par_ct = paranoid_encrypt(&KEY_32, &NONCE_24, &aes_key, &NONCE_12, 0, PLAINTEXT).unwrap();
    assert_ne!(std_ct, par_ct);
}

// ── Nonce increment ───────────────────────────────────────────────────────

#[test]
fn increment_nonce_basic() {
    let mut n = [0u8; 24];
    increment_nonce(&mut n);
    assert_eq!(n[0], 1);
    assert_eq!(n[1..], [0u8; 23]);
}

#[test]
fn increment_nonce_carry() {
    let mut n = [0u8; 4];
    n[0] = 0xFF;
    increment_nonce(&mut n);
    assert_eq!(n, [0x00, 0x01, 0x00, 0x00]);
}
