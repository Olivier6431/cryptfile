//! Primitives de chiffrement : XChaCha20-Poly1305 et AES-256-GCM.
//!
//! Mode standard   : XChaCha20-Poly1305 seul.
//! Mode paranoïaque: AES-256-GCM (1re passe) → XChaCha20-Poly1305 (2e passe).
//!
//! Chaque chunk inclut son index dans l'AAD pour prévenir les attaques
//! par réordonnancement (reordering attacks).

use aes_gcm::Aes256Gcm;
use anyhow::Result;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};

use crate::crypto::secret::with_clean_stack;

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
///
/// # Errors
///
/// Échoue si la bibliothèque refuse le message (trop long).
pub fn xchacha_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let aad = chunk_aad(chunk_index);

    with_clean_stack(|| {
        XChaCha20Poly1305::new(key.into()).encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
    })
    .map_err(|_| anyhow::anyhow!("Chiffrement XChaCha20-Poly1305 échoué"))
}

/// Déchiffre un chunk XChaCha20-Poly1305.
///
/// # Errors
///
/// Échoue si le tag est invalide : données corrompues ou mauvaise clé.
pub fn xchacha_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let aad = chunk_aad(chunk_index);

    with_clean_stack(|| {
        XChaCha20Poly1305::new(key.into()).decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
    })
    .map_err(|_| {
        anyhow::anyhow!("Déchiffrement échoué : mot de passe incorrect ou données corrompues")
    })
}

// ─── AES-256-GCM (mode paranoïaque) ──────────────────────────────────────────

/// Chiffre un chunk avec AES-256-GCM (1re passe en mode paranoïaque).
///
/// # Errors
///
/// Échoue si la bibliothèque refuse le message (trop long).
pub fn aes_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let aad = chunk_aad(chunk_index);

    with_clean_stack(|| {
        Aes256Gcm::new(key.into()).encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
    })
    .map_err(|_| anyhow::anyhow!("Chiffrement AES-256-GCM échoué"))
}

/// Déchiffre un chunk AES-256-GCM.
///
/// # Errors
///
/// Échoue si le tag est invalide : données corrompues ou mauvaise clé.
pub fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let aad = chunk_aad(chunk_index);

    with_clean_stack(|| {
        Aes256Gcm::new(key.into()).decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
    })
    .map_err(|_| anyhow::anyhow!("Déchiffrement AES-256-GCM échoué"))
}

// ─── Cascade paranoïaque ──────────────────────────────────────────────────────

/// Chiffre en mode paranoïaque : AES-256-GCM puis XChaCha20-Poly1305.
///
/// La sortie est : XChaCha20(AES(plaintext)).
/// Les deux nonces/clés doivent être indépendants (dérivés via HKDF).
///
/// # Errors
///
/// Échoue si l'un des deux chiffrements refuse le message (trop long).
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
///
/// # Errors
///
/// Échoue si l'un des deux tags est invalide.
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
mod tests;
