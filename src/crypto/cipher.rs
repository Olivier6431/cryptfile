//! Primitives de chiffrement : XChaCha20-Poly1305 et AES-256-GCM.
//!
//! Mode standard   : XChaCha20-Poly1305 seul.
//! Mode paranoïaque: AES-256-GCM (1re passe) → XChaCha20-Poly1305 (2e passe).
//!
//! Chaque chunk inclut son index dans l'AAD pour prévenir les attaques
//! par réordonnancement (reordering attacks).

use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use anyhow::Result;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

/// Taille d'un chunk en clair lors du chiffrement en streaming.
pub const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB

/// Taille du tag d'authentification ajouté par chaque AEAD (Poly1305 ou GCM).
pub const AEAD_TAG_SIZE: usize = 16;

// ─── Helpers internes ─────────────────────────────────────────────────────────

/// Encode l'index du chunk en AAD pour lier chaque chunk à sa position.
#[inline]
fn chunk_aad(index: u64) -> [u8; 8] {
    index.to_le_bytes()
}

// ─── XChaCha20-Poly1305 ───────────────────────────────────────────────────────

/// Chiffre un chunk avec XChaCha20-Poly1305.
///
/// Retourne `ciphertext || tag` (tag de 16 bytes ajouté à la fin).
pub fn xchacha_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("Longueur de clé XChaCha20 invalide"))?;
    let nonce = XNonce::from_slice(nonce);
    let aad = chunk_aad(chunk_index);

    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("Chiffrement XChaCha20-Poly1305 échoué"))
}

/// Déchiffre un chunk XChaCha20-Poly1305.
///
/// Retourne une erreur si le tag est invalide (données corrompues ou
/// mauvais mot de passe).
pub fn xchacha_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("Longueur de clé XChaCha20 invalide"))?;
    let nonce = XNonce::from_slice(nonce);
    let aad = chunk_aad(chunk_index);

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            anyhow::anyhow!("Déchiffrement échoué : mot de passe incorrect ou données corrompues")
        })
}

// ─── AES-256-GCM (mode paranoïaque) ──────────────────────────────────────────

/// Chiffre un chunk avec AES-256-GCM (1re passe en mode paranoïaque).
pub fn aes_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("Longueur de clé AES-256-GCM invalide"))?;
    let nonce = AesNonce::from_slice(nonce);
    let aad = chunk_aad(chunk_index);

    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("Chiffrement AES-256-GCM échoué"))
}

/// Déchiffre un chunk AES-256-GCM.
pub fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("Longueur de clé AES-256-GCM invalide"))?;
    let nonce = AesNonce::from_slice(nonce);
    let aad = chunk_aad(chunk_index);

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("Déchiffrement AES-256-GCM échoué"))
}

// ─── Cascade paranoïaque ──────────────────────────────────────────────────────

/// Chiffre en mode paranoïaque : AES-256-GCM puis XChaCha20-Poly1305.
///
/// La sortie est : XChaCha20(AES(plaintext)).
/// Les deux nonces/clés doivent être indépendants (dérivés via HKDF).
pub fn paranoid_encrypt(
    xchacha_key: &[u8; 32],
    xchacha_nonce: &[u8; 24],
    aes_key: &[u8; 32],
    aes_nonce: &[u8; 12],
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let after_aes = aes_gcm_encrypt(aes_key, aes_nonce, chunk_index, plaintext)?;
    xchacha_encrypt(xchacha_key, xchacha_nonce, chunk_index, &after_aes)
}

/// Déchiffre en mode paranoïaque : XChaCha20-Poly1305 puis AES-256-GCM.
pub fn paranoid_decrypt(
    xchacha_key: &[u8; 32],
    xchacha_nonce: &[u8; 24],
    aes_key: &[u8; 32],
    aes_nonce: &[u8; 12],
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let after_xchacha = xchacha_decrypt(xchacha_key, xchacha_nonce, chunk_index, ciphertext)?;
    aes_gcm_decrypt(aes_key, aes_nonce, chunk_index, &after_xchacha)
}

// ─── Gestion des nonces ───────────────────────────────────────────────────────

/// Incrémente un nonce traité comme un entier little-endian.
///
/// Utilisé pour obtenir un nonce unique par chunk à partir d'un nonce de base.
/// Avec 24 bytes (XChaCha20), le compteur peut aller jusqu'à 2^192 chunks.
pub fn increment_nonce(nonce: &mut [u8]) {
    for byte in nonce.iter_mut() {
        let (val, carry) = byte.overflowing_add(1);
        *byte = val;
        if !carry {
            break;
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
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
        let par_ct =
            paranoid_encrypt(&KEY_32, &NONCE_24, &aes_key, &NONCE_12, 0, PLAINTEXT).unwrap();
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
}
