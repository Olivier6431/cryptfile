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
//! flags, comment_len…) restent lisibles tels quels en tête de fichier.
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
use std::io::{Cursor, Read, Write};

use crate::crypto::kdf::KdfParams;
use crate::format::ecc;

// ─── Constantes ───────────────────────────────────────────────────────────────

pub const MAGIC: [u8; 9] = *b"CRYPTFIL\x00";
/// v2 : l'en-tête complet est couvert par le MAC global keyed (BLAKE3).
/// Le checksum de fin d'en-tête ne sert qu'à détecter la corruption accidentelle ;
/// l'authenticité (flags, commentaire, params KDF…) est garantie par le MAC.
pub const CURRENT_VERSION: u16 = 2;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub flags: Flags,

    /// Commentaire en clair (max 65 535 bytes UTF-8). Vide par défaut.
    pub comment: String,

    // Argon2id
    pub argon2_mem_kib: u32,
    pub argon2_iter: u32,
    pub argon2_para: u32,
    pub argon2_salt: [u8; 32],

    // HKDF
    pub hkdf_salt: [u8; 32],

    // Nonces
    pub xchacha_nonce: [u8; 24],
    pub aes_nonce: [u8; 12],

    // Hashes de vérification (stockés en clair dans l'en-tête)
    /// BLAKE3 keyed de la MasterKey (post-mix keyfiles) — détection rapide de
    /// mauvais mot de passe. Tester un mot de passe exige Argon2id + keyfiles.
    pub key_hash: [u8; 32],
    /// BLAKE3 de la KeyfileKey, keyed par la clé maître pré-mix (zéros si
    /// aucun keyfile). Tester un keyfile exige le mot de passe + Argon2id :
    /// aucun oracle hors-ligne sur l'un des facteurs pris isolément.
    pub keyfile_hash: [u8; 32],
}

impl Header {
    /// Constructeur principal utilisé lors du chiffrement.
    pub fn new(
        flags: Flags,
        comment: String,
        kdf_params: &KdfParams,
        argon2_salt: [u8; 32],
        hkdf_salt: [u8; 32],
        xchacha_nonce: [u8; 24],
        aes_nonce: [u8; 12],
        key_hash: [u8; 32],
        keyfile_hash: [u8; 32],
    ) -> Result<Self> {
        if comment.len() > MAX_COMMENT_LEN {
            anyhow::bail!(
                "Commentaire trop long ({} bytes, max {})",
                comment.len(),
                MAX_COMMENT_LEN
            );
        }
        Ok(Self {
            flags,
            comment,
            argon2_mem_kib: kdf_params.memory_kib,
            argon2_iter: kdf_params.iterations,
            argon2_para: kdf_params.parallelism,
            argon2_salt,
            hkdf_salt,
            xchacha_nonce,
            aes_nonce,
            key_hash,
            keyfile_hash,
        })
    }

    /// Extrait les paramètres KDF pour reconstruire Argon2id lors du déchiffrement.
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.argon2_mem_kib,
            iterations: self.argon2_iter,
            parallelism: self.argon2_para,
        }
    }

    /// Taille totale de cet en-tête sérialisé (header + checksum inclus),
    /// **avant** encodage Reed-Solomon.
    pub fn serialized_size(&self) -> usize {
        BASE_HEADER_SIZE + self.comment.len()
    }

    /// Taille de l'en-tête tel qu'écrit sur le disque (après encodage RS).
    pub fn encoded_size(&self) -> usize {
        self.serialized_size().div_ceil(ecc::DATA_BYTES) * ecc::ENCODED_BYTES
    }

    /// Sérialise puis encode en Reed-Solomon pour l'écriture sur disque.
    pub fn to_bytes_encoded(&self) -> Result<Vec<u8>> {
        Ok(ecc::encode_slice(&self.to_bytes()?))
    }

    // ── Sérialisation ──────────────────────────────────────────────────────────

    /// Sérialise en bytes et ajoute le checksum BLAKE3 en fin de buffer.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.serialized_size());

        // Magic
        buf.write_all(&MAGIC).unwrap();

        // Version
        buf.write_all(&CURRENT_VERSION.to_le_bytes()).unwrap();

        // Flags
        buf.write_all(&self.flags.bits().to_le_bytes()).unwrap();

        // Commentaire
        let comment_bytes = self.comment.as_bytes();
        let comment_len = comment_bytes.len() as u32;
        buf.write_all(&comment_len.to_le_bytes()).unwrap();
        buf.write_all(comment_bytes).unwrap();

        // Argon2 params
        buf.write_all(&self.argon2_mem_kib.to_le_bytes()).unwrap();
        buf.write_all(&self.argon2_iter.to_le_bytes()).unwrap();
        buf.write_all(&self.argon2_para.to_le_bytes()).unwrap();

        // Salts & nonces
        buf.write_all(&self.argon2_salt).unwrap();
        buf.write_all(&self.hkdf_salt).unwrap();
        buf.write_all(&self.xchacha_nonce).unwrap();
        buf.write_all(&self.aes_nonce).unwrap();

        // Hashes de vérification
        buf.write_all(&self.key_hash).unwrap();
        buf.write_all(&self.keyfile_hash).unwrap();

        // Checksum BLAKE3 de tout ce qui précède
        let checksum = blake3::hash(&buf);
        buf.write_all(checksum.as_bytes()).unwrap();

        Ok(buf)
    }

    // ── Désérialisation ────────────────────────────────────────────────────────

    /// Désérialise depuis un slice de bytes en vérifiant le checksum.
    ///
    /// Retourne le Header parsé et le nombre de bytes consommés
    /// (= `header.serialized_size()`), utile pour positionner le curseur
    /// au début du ciphertext.
    pub fn from_bytes(data: &[u8]) -> Result<(Self, usize)> {
        // Taille minimale : header sans commentaire.
        if data.len() < BASE_HEADER_SIZE {
            anyhow::bail!(
                "Données trop courtes pour un en-tête valide ({} < {})",
                data.len(),
                BASE_HEADER_SIZE
            );
        }

        let mut cursor = Cursor::new(data);

        // Magic
        let mut magic = [0u8; 9];
        cursor.read_exact(&mut magic).context("Lecture magic")?;
        if magic != MAGIC {
            anyhow::bail!("Pas un fichier cryptfile : magic invalide");
        }

        // Version
        let version = read_u16_le(&mut cursor).context("Lecture version")?;
        if version != CURRENT_VERSION {
            anyhow::bail!("Version non supportée : {version} (attendu {CURRENT_VERSION})");
        }

        // Flags
        let flags_raw = read_u32_le(&mut cursor).context("Lecture flags")?;
        let flags = Flags::from_bits(flags_raw)
            .ok_or_else(|| anyhow::anyhow!("Flags inconnus : 0x{flags_raw:08X}"))?;

        // Commentaire
        let comment_len = read_u32_le(&mut cursor).context("Lecture comment_len")? as usize;
        if comment_len > MAX_COMMENT_LEN {
            anyhow::bail!("Commentaire trop long : {comment_len} bytes");
        }
        let mut comment_bytes = vec![0u8; comment_len];
        cursor
            .read_exact(&mut comment_bytes)
            .context("Lecture commentaire")?;
        let comment = String::from_utf8(comment_bytes).context("Commentaire UTF-8 invalide")?;

        // Argon2 params
        let argon2_mem_kib = read_u32_le(&mut cursor).context("Lecture argon2_mem")?;
        let argon2_iter = read_u32_le(&mut cursor).context("Lecture argon2_iter")?;
        let argon2_para = read_u32_le(&mut cursor).context("Lecture argon2_para")?;

        // Salts & nonces
        let argon2_salt = read_fixed::<32>(&mut cursor).context("Lecture argon2_salt")?;
        let hkdf_salt = read_fixed::<32>(&mut cursor).context("Lecture hkdf_salt")?;
        let xchacha_nonce = read_fixed::<24>(&mut cursor).context("Lecture xchacha_nonce")?;
        let aes_nonce = read_fixed::<12>(&mut cursor).context("Lecture aes_nonce")?;

        // Hashes de vérification
        let key_hash = read_fixed::<32>(&mut cursor).context("Lecture key_hash")?;
        let keyfile_hash = read_fixed::<32>(&mut cursor).context("Lecture keyfile_hash")?;

        // Position actuelle = offset du checksum
        let checksum_offset = cursor.position() as usize;

        // Checksum (32 bytes)
        let stored_checksum = read_fixed::<32>(&mut cursor).context("Lecture checksum")?;

        // Vérification : BLAKE3 sur les bytes 0..checksum_offset
        let computed = blake3::hash(&data[..checksum_offset]);
        if computed.as_bytes() != &stored_checksum {
            anyhow::bail!(
                "Checksum de l'en-tête invalide : fichier corrompu ou tronqué"
            );
        }

        let total_consumed = cursor.position() as usize;

        Ok((
            Self {
                flags,
                comment,
                argon2_mem_kib,
                argon2_iter,
                argon2_para,
                argon2_salt,
                hkdf_salt,
                xchacha_nonce,
                aes_nonce,
                key_hash,
                keyfile_hash,
            },
            total_consumed,
        ))
    }

    /// Lit un Header RS-encodé depuis un `std::io::Read`.
    ///
    /// Décode le premier bloc RS (136 bytes) pour connaître `comment_len`,
    /// puis lit et décode les blocs restants. Les blocs corrompus sont
    /// réparés quand c'est possible (≤ 4 bytes par bloc) ; une corruption
    /// irréparable est détectée par le checksum lors de la désérialisation.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self> {
        // 1. Premier bloc RS → 128 premiers bytes du header en clair
        //    (magic 9 + version 2 + flags 4 + comment_len 4 = 19 bytes utiles).
        let mut first = [0u8; ecc::ENCODED_BYTES];
        reader
            .read_exact(&mut first)
            .context("Lecture du premier bloc d'en-tête")?;
        let first_decoded = ecc::decode_slice(&first)?;

        let raw0 = &first_decoded.data;
        if raw0[..MAGIC.len()] != MAGIC {
            anyhow::bail!("Pas un fichier cryptfile : magic invalide");
        }
        let comment_len = u32::from_le_bytes(raw0[15..19].try_into().unwrap()) as usize;
        if comment_len > MAX_COMMENT_LEN {
            anyhow::bail!("Commentaire trop long dans le header : {comment_len}");
        }

        // 2. Lire les blocs RS restants.
        let total_raw = BASE_HEADER_SIZE + comment_len;
        let num_blocks = total_raw.div_ceil(ecc::DATA_BYTES);
        let mut encoded = Vec::with_capacity(num_blocks * ecc::ENCODED_BYTES);
        encoded.extend_from_slice(&first);
        encoded.resize(num_blocks * ecc::ENCODED_BYTES, 0);
        reader
            .read_exact(&mut encoded[ecc::ENCODED_BYTES..])
            .context("Lecture du corps d'en-tête")?;

        // 3. Décoder (avec réparation éventuelle) et désérialiser.
        let decoded = ecc::decode_slice(&encoded)?;
        if !decoded.repaired_blocks.is_empty() {
            eprintln!(
                "[RS] {} bloc(s) d'en-tête réparé(s)",
                decoded.repaired_blocks.len()
            );
        }
        let (header, _) = Self::from_bytes(&decoded.data[..total_raw])?;
        Ok(header)
    }
}

// ─── Helpers de lecture ───────────────────────────────────────────────────────

fn read_u16_le(cursor: &mut Cursor<&[u8]>) -> std::io::Result<u16> {
    let mut buf = [0u8; 2];
    cursor.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32_le(cursor: &mut Cursor<&[u8]>) -> std::io::Result<u32> {
    let mut buf = [0u8; 4];
    cursor.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_fixed<const N: usize>(cursor: &mut Cursor<&[u8]>) -> std::io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    cursor.read_exact(&mut buf)?;
    Ok(buf)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> Header {
        Header {
            flags: Flags::PARANOID | Flags::COMPRESSED,
            comment: "Fichier de test".to_string(),
            argon2_mem_kib: 256 * 1024,
            argon2_iter: 4,
            argon2_para: 4,
            argon2_salt: [0x11u8; 32],
            hkdf_salt: [0x22u8; 32],
            xchacha_nonce: [0x33u8; 24],
            aes_nonce: [0x44u8; 12],
            key_hash: [0x55u8; 32],
            keyfile_hash: [0x00u8; 32],
        }
    }

    fn empty_comment_header() -> Header {
        Header {
            comment: String::new(),
            flags: Flags::default(),
            argon2_mem_kib: 64 * 1024,
            argon2_iter: 2,
            argon2_para: 1,
            argon2_salt: [0xAAu8; 32],
            hkdf_salt: [0xBBu8; 32],
            xchacha_nonce: [0xCCu8; 24],
            aes_nonce: [0xDDu8; 12],
            key_hash: [0xEEu8; 32],
            keyfile_hash: [0xFFu8; 32],
        }
    }

    // ── Sérialisation / désérialisation ───────────────────────────────────────

    #[test]
    fn roundtrip_with_comment() {
        let h = sample_header();
        let bytes = h.to_bytes().unwrap();
        let (parsed, consumed) = Header::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, h);
        assert_eq!(consumed, bytes.len());
    }

    #[test]
    fn roundtrip_empty_comment() {
        let h = empty_comment_header();
        let bytes = h.to_bytes().unwrap();
        let (parsed, _) = Header::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, h);
    }

    #[test]
    fn serialized_size_matches_actual_bytes() {
        let h = sample_header();
        let bytes = h.to_bytes().unwrap();
        assert_eq!(h.serialized_size(), bytes.len());
    }

    #[test]
    fn base_size_correct_for_empty_comment() {
        let h = empty_comment_header();
        assert_eq!(h.serialized_size(), BASE_HEADER_SIZE);
    }

    // ── Intégrité ─────────────────────────────────────────────────────────────

    #[test]
    fn tampered_flag_detected_by_checksum() {
        let h = sample_header();
        let mut bytes = h.to_bytes().unwrap();
        bytes[11] ^= 0x01; // Altérer un bit du champ FLAGS.
        assert!(Header::from_bytes(&bytes).is_err());
    }

    #[test]
    fn tampered_salt_detected_by_checksum() {
        let h = sample_header();
        let mut bytes = h.to_bytes().unwrap();
        // Altérer argon2_salt (à l'offset 31 + comment.len()).
        let salt_offset = 31 + h.comment.len();
        bytes[salt_offset] ^= 0xFF;
        assert!(Header::from_bytes(&bytes).is_err());
    }

    #[test]
    fn truncated_header_rejected() {
        let h = sample_header();
        let bytes = h.to_bytes().unwrap();
        assert!(Header::from_bytes(&bytes[..100]).is_err());
    }

    // ── Magic & version ───────────────────────────────────────────────────────

    #[test]
    fn wrong_magic_rejected() {
        let h = sample_header();
        let mut bytes = h.to_bytes().unwrap();
        bytes[0] = b'X'; // Casser le magic.
        assert!(Header::from_bytes(&bytes).is_err());
    }

    #[test]
    fn wrong_version_rejected() {
        let h = sample_header();
        let mut bytes = h.to_bytes().unwrap();
        // Version en LE à l'offset 9 (après magic de 9 bytes).
        bytes[9] = 0xFF;
        bytes[10] = 0xFF; // Version = 65535.
        // Le checksum sera aussi invalide, mais on teste le rejet de version.
        assert!(Header::from_bytes(&bytes).is_err());
    }

    // ── Flags ─────────────────────────────────────────────────────────────────

    #[test]
    fn all_flags_roundtrip() {
        let all_flags = Flags::all();
        let mut h = empty_comment_header();
        h.flags = all_flags;
        let bytes = h.to_bytes().unwrap();
        let (parsed, _) = Header::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.flags, all_flags);
    }

    #[test]
    fn no_flags_roundtrip() {
        let mut h = empty_comment_header();
        h.flags = Flags::empty();
        let bytes = h.to_bytes().unwrap();
        let (parsed, _) = Header::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.flags, Flags::empty());
    }

    // ── read_from ─────────────────────────────────────────────────────────────

    #[test]
    fn read_from_roundtrip() {
        let h = sample_header();
        let mut bytes = h.to_bytes_encoded().unwrap();
        // Simuler un fichier : header suivi de données arbitraires.
        bytes.extend_from_slice(b"CIPHERTEXT_PLACEHOLDER");
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let parsed = Header::read_from(&mut cursor).unwrap();
        assert_eq!(parsed, h);
        // Le curseur doit être positionné juste après le header encodé.
        assert_eq!(cursor.position() as usize, h.encoded_size());
    }

    #[test]
    fn read_from_repairs_corrupted_header() {
        let h = sample_header();
        let mut bytes = h.to_bytes_encoded().unwrap();
        // Corrompre 1 byte dans le premier bloc ET 1 byte dans le deuxième :
        // chacun est réparable indépendamment par la parité RS de son bloc.
        bytes[30] ^= 0xFF;
        bytes[200] ^= 0x55;
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let parsed = Header::read_from(&mut cursor).unwrap();
        assert_eq!(parsed, h);
    }

    #[test]
    fn encoded_size_is_multiple_of_rs_blocks() {
        let h = empty_comment_header();
        // 227 bytes → 2 blocs de 136 = 272.
        assert_eq!(h.encoded_size(), 272);
        assert_eq!(h.to_bytes_encoded().unwrap().len(), 272);
    }

    // ── kdf_params ────────────────────────────────────────────────────────────

    #[test]
    fn kdf_params_extracted_correctly() {
        let h = sample_header();
        let p = h.kdf_params();
        assert_eq!(p.memory_kib, h.argon2_mem_kib);
        assert_eq!(p.iterations, h.argon2_iter);
        assert_eq!(p.parallelism, h.argon2_para);
    }

    // ── Commentaire long ──────────────────────────────────────────────────────

    #[test]
    fn max_length_comment_accepted() {
        let mut h = empty_comment_header();
        h.comment = "A".repeat(MAX_COMMENT_LEN);
        assert!(h.to_bytes().is_ok());
    }

    #[test]
    fn oversized_comment_rejected() {
        let kdf = KdfParams {
            memory_kib: 64 * 1024,
            iterations: 2,
            parallelism: 1,
        };
        let result = Header::new(
            Flags::empty(),
            "B".repeat(MAX_COMMENT_LEN + 1),
            &kdf,
            [0u8; 32],
            [0u8; 32],
            [0u8; 24],
            [0u8; 12],
            [0u8; 32],
            [0u8; 32],
        );
        assert!(result.is_err());
    }
}
