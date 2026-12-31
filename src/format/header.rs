//! Sérialisation/désérialisation de l'en-tête de fichier `.crypt`.
//!
//! ## Layout binaire (little-endian)
//!
//! ## Encodage sur disque (v2)
//!
//! L'en-tête sérialisé ci-dessous est **toujours** encodé Reed-Solomon
//! (RS 128→136, voir `format::ecc`) avant écriture : chaque bloc de 128 bytes
//! reçoit 8 bytes de parité, permettant de réparer jusqu'à 4 bytes corrompus
//! par bloc. Le layout ci-dessous décrit les bytes *avant* encodage RS.
//! L'encodage étant systématique, les 128 premiers bytes (magic, version,
//! flags, `comment_len`…) restent lisibles tels quels en tête de fichier.
//!
//! ```text
//! Offset  Taille  Champ
//! ──────────────────────────────────────────────────────────────────
//!  0       9      MAGIC        : b"CRYPTFIL\x00"
//!  9       2      VERSION      : u16 LE
//! 11       4      FLAGS        : u32 LE  (bitfield, voir Flags)
//! 15       4      COMMENT_LEN  : u32 LE  (0 si absent, max 65535)
//! 19       N      COMMENT      : UTF-8 bytes (N = COMMENT_LEN)
//! 19+N     4      ARGON2_MEM   : u32 LE  (KiB)
//! 23+N     4      ARGON2_ITER  : u32 LE
//! 27+N     4      ARGON2_PARA  : u32 LE
//! 31+N    32      ARGON2_SALT
//! 63+N    32      HKDF_SALT
//! 95+N    24      XCHACHA_NONCE
//! 119+N   12      AES_NONCE    (présent même en mode standard, ignoré)
//! 131+N   32      KEY_HASH     (BLAKE3 de la MasterKey — vérif password)
//! 163+N   32      KEYFILE_HASH (BLAKE3 de la KeyfileKey — vérif keyfile)
//! 195+N   32      HEADER_CHKSUM (BLAKE3 de tous les bytes précédents)
//! ──────────────────────────────────────────────────────────────────
//! 227+N   ---     Ciphertext (suivi du AUTH_TAG de 32 bytes à la fin)
//! ```

use anyhow::{Context, Result};
use bitflags::bitflags;

use crate::crypto::kdf::KdfParams;
use crate::format::ecc;

mod parse;

// ─── Constantes ───────────────────────────────────────────────────────────────

/// Fichier créé par une autre version de cryptfile. Il n'est pas forcément abîmé.
#[derive(Debug)]
pub struct UnsupportedFormat(pub(crate) String);

impl std::fmt::Display for UnsupportedFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedFormat {}

/// Identifiant placé au début de chaque fichier.
pub const MAGIC: [u8; 9] = *b"CRYPTFIL\x00";
/// v2 : l'en-tête complet est couvert par le MAC global keyed (BLAKE3).
/// Le checksum de fin d'en-tête ne sert qu'à détecter la corruption accidentelle ;
/// l'authenticité (flags, commentaire, params KDF…) est garantie par le MAC.
pub const CURRENT_VERSION: u16 = 2;
/// Taille maximale du commentaire, en octets.
pub const MAX_COMMENT_LEN: usize = 65_535;

/// Taille du header hors commentaire (octets).
pub const BASE_HEADER_SIZE: usize = 227;

// ─── Flags ────────────────────────────────────────────────────────────────────

bitflags! {
    /// Bitfield stocké sur 4 bytes dans l'en-tête.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Flags: u32 {
        /// Mode paranoïaque : AES-256-GCM (1re passe) + XChaCha20-Poly1305 (2e passe).
        const PARANOID        = 1 << 0;
        /// Reed-Solomon activé sur les blocs de données.
        const REED_SOLOMON    = 1 << 1;
        /// Compression gzip avant chiffrement.
        const COMPRESSED      = 1 << 2;
        /// Un keyfile est requis pour déchiffrer.
        const KEYFILE         = 1 << 3;
        /// L'ordre des keyfiles est significatif (hash ordonné).
        const KEYFILE_ORDERED = 1 << 4;
        /// Le plaintext est une archive tar (chiffrement d'un dossier complet).
        const ARCHIVE         = 1 << 5;
        /// Padding de taille (Padmé) : octets aléatoires après le tag pour
        /// masquer la taille réelle du plaintext. Incompatible avec DENIABILITY.
        const PADDED          = 1 << 6;
    }
}

// ─── Struct Header ────────────────────────────────────────────────────────────

/// En-tête d'un fichier chiffré. Tous ses champs sont lisibles sans mot de passe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Options utilisées au chiffrement.
    pub flags: Flags,

    /// Commentaire en clair (max 65 535 bytes UTF-8). Vide par défaut.
    pub comment: String,

    // Argon2id
    /// Mémoire Argon2id, en Kio.
    pub argon2_mem_kib: u32,
    /// Passes Argon2id.
    pub argon2_iter: u32,
    /// Parallélisme Argon2id.
    pub argon2_para: u32,
    /// Sel Argon2id, aléatoire.
    pub argon2_salt: [u8; 32],

    // HKDF
    /// Sel HKDF, aléatoire.
    pub hkdf_salt: [u8; 32],

    // Nonces
    /// Nonce XChaCha20 du premier bloc, incrémenté ensuite.
    pub xchacha_nonce: [u8; 24],
    /// Nonce AES-GCM du premier bloc, incrémenté ensuite.
    pub aes_nonce: [u8; 12],

    // Hashes de vérification (stockés en clair dans l'en-tête)
    /// BLAKE3 keyed de la `MasterKey` (post-mix keyfiles) — détection rapide de
    /// mauvais mot de passe. Tester un mot de passe exige Argon2id + keyfiles.
    pub key_hash: [u8; 32],
    /// BLAKE3 de la `KeyfileKey`, keyed par la clé maître pré-mix (zéros si
    /// aucun keyfile). Tester un keyfile exige le mot de passe + Argon2id :
    /// aucun oracle hors-ligne sur l'un des facteurs pris isolément.
    pub keyfile_hash: [u8; 32],
}

impl Header {
    /// Extrait les paramètres KDF pour reconstruire Argon2id lors du déchiffrement.
    #[must_use]
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.argon2_mem_kib,
            iterations: self.argon2_iter,
            parallelism: self.argon2_para,
        }
    }

    /// Taille totale de cet en-tête sérialisé (header + checksum inclus),
    /// **avant** encodage Reed-Solomon.
    #[must_use]
    pub fn serialized_size(&self) -> usize {
        BASE_HEADER_SIZE.saturating_add(self.comment.len())
    }

    /// Taille de l'en-tête tel qu'écrit sur le disque (après encodage RS).
    #[must_use]
    pub fn encoded_size(&self) -> usize {
        ecc::encoded_len(self.serialized_size())
    }

    /// Sérialise puis encode en Reed-Solomon pour l'écriture sur disque.
    ///
    /// # Errors
    ///
    /// Échoue si le commentaire dépasse [`MAX_COMMENT_LEN`].
    pub fn to_bytes_encoded(&self) -> Result<Vec<u8>> {
        Ok(ecc::encode_slice(&self.to_bytes()?))
    }

    // ── Sérialisation ──────────────────────────────────────────────────────────

    /// Sérialise en bytes et ajoute le checksum BLAKE3 en fin de buffer.
    ///
    /// # Errors
    ///
    /// Échoue si le commentaire dépasse [`MAX_COMMENT_LEN`].
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        anyhow::ensure!(
            self.comment.len() <= MAX_COMMENT_LEN,
            "Commentaire trop long ({} bytes, max {MAX_COMMENT_LEN})",
            self.comment.len()
        );
        let mut buf = Vec::with_capacity(self.serialized_size());

        // Magic
        buf.extend_from_slice(&MAGIC);

        // Version
        buf.extend_from_slice(&CURRENT_VERSION.to_le_bytes());

        // Flags
        buf.extend_from_slice(&self.flags.bits().to_le_bytes());

        // Commentaire
        let comment_bytes = self.comment.as_bytes();
        let comment_len = u32::try_from(comment_bytes.len()).context("Commentaire trop long")?;
        buf.extend_from_slice(&comment_len.to_le_bytes());
        buf.extend_from_slice(comment_bytes);

        // Argon2 params
        buf.extend_from_slice(&self.argon2_mem_kib.to_le_bytes());
        buf.extend_from_slice(&self.argon2_iter.to_le_bytes());
        buf.extend_from_slice(&self.argon2_para.to_le_bytes());

        // Salts & nonces
        buf.extend_from_slice(&self.argon2_salt);
        buf.extend_from_slice(&self.hkdf_salt);
        buf.extend_from_slice(&self.xchacha_nonce);
        buf.extend_from_slice(&self.aes_nonce);

        // Hashes de vérification
        buf.extend_from_slice(&self.key_hash);
        buf.extend_from_slice(&self.keyfile_hash);

        // Checksum BLAKE3 de tout ce qui précède
        let checksum = blake3::hash(&buf);
        buf.extend_from_slice(checksum.as_bytes());

        Ok(buf)
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
