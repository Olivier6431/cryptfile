//! Lecture et validation d'un en-tête.

use std::io::{Cursor, Read};

use anyhow::{Context, Result};
use subtle::ConstantTimeEq;

use super::{
    BASE_HEADER_SIZE, CURRENT_VERSION, Flags, Header, MAGIC, MAX_COMMENT_LEN, UnsupportedFormat,
};
use crate::format::ecc;

impl Header {
    /// Désérialise depuis un slice de bytes en vérifiant le checksum.
    ///
    /// Retourne le Header parsé et le nombre de bytes consommés
    /// (= `header.serialized_size()`), utile pour positionner le curseur
    /// au début du ciphertext.
    ///
    /// # Errors
    ///
    /// Échoue si l'en-tête est tronqué, corrompu ou d'une version inconnue.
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
        ensure_known_version(version)?;

        // Flags
        let flags_raw = read_u32_le(&mut cursor).context("Lecture flags")?;
        let flags = Flags::from_bits(flags_raw)
            .ok_or_else(|| UnsupportedFormat(format!("Flags inconnus : 0x{flags_raw:08X}")))?;

        // Commentaire
        let raw_len = read_u32_le(&mut cursor).context("Lecture comment_len")?;
        let comment_len = checked_comment_len(raw_len)?;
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
        let checksum_offset = usize::try_from(cursor.position())?;

        // Checksum (32 bytes)
        let stored_checksum = read_fixed::<32>(&mut cursor).context("Lecture checksum")?;

        // Vérification : BLAKE3 sur les bytes 0..checksum_offset
        let covered = data.get(..checksum_offset).context("En-tête incohérent")?;
        let computed = blake3::hash(covered);
        if !bool::from(computed.as_bytes().ct_eq(&stored_checksum)) {
            anyhow::bail!("Checksum de l'en-tête invalide : fichier corrompu ou tronqué");
        }

        let total_consumed = usize::try_from(cursor.position())?;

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
    ///
    /// # Errors
    ///
    /// Échoue si la lecture échoue, ou si l'en-tête est invalide ou irréparable.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self> {
        Ok(Self::read_counting(reader)?.0)
    }

    /// Comme [`Header::read_from`], avec le nombre de blocs réparés.
    pub(crate) fn read_counting<R: Read>(reader: &mut R) -> Result<(Self, usize)> {
        // 1. Premier bloc RS → 128 premiers bytes du header en clair
        //    (magic 9 + version 2 + flags 4 + comment_len 4 = 19 bytes utiles).
        let mut first = [0u8; ecc::ENCODED_BYTES];
        reader
            .read_exact(&mut first)
            .context("Lecture du premier bloc d'en-tête")?;
        let first_decoded = ecc::decode_slice(&first)?;

        let raw0 = &first_decoded.data;
        if !raw0.starts_with(&MAGIC) {
            anyhow::bail!("Pas un fichier cryptfile : magic invalide");
        }
        // Avant le reste : une autre version peut être organisée autrement.
        let version = raw0.get(MAGIC.len()..).and_then(<[u8]>::first_chunk);
        ensure_known_version(u16::from_le_bytes(*version.context("Lecture version")?))?;
        let raw_len = raw0
            .get(COMMENT_LEN_OFFSET..)
            .and_then(|bytes| bytes.first_chunk::<4>())
            .context("Lecture comment_len")?;
        let comment_len = checked_comment_len(u32::from_le_bytes(*raw_len))?;

        // 2. Lire les blocs RS restants.
        let total_raw = BASE_HEADER_SIZE.saturating_add(comment_len);
        let mut encoded = vec![0u8; ecc::encoded_len(total_raw)];
        let (start, body) = encoded
            .split_first_chunk_mut()
            .context("En-tête incohérent")?;
        *start = first;
        reader
            .read_exact(body)
            .context("Lecture du corps d'en-tête")?;

        // 3. Décoder (avec réparation éventuelle) et désérialiser.
        let decoded = ecc::decode_slice(&encoded)?;
        let raw = decoded
            .data
            .get(..total_raw)
            .context("En-tête incohérent")?;
        let (header, _) = Self::from_bytes(raw)?;
        Ok((header, decoded.repaired_blocks.len()))
    }
}

// ─── Helpers de lecture ───────────────────────────────────────────────────────

/// Position de `comment_len`, après le magic, la version et les flags.
const COMMENT_LEN_OFFSET: usize = MAGIC.len() + 2 + 4;

fn ensure_known_version(version: u16) -> Result<(), UnsupportedFormat> {
    if version == CURRENT_VERSION {
        return Ok(());
    }
    Err(UnsupportedFormat(format!(
        "Version non supportée : {version} (attendu {CURRENT_VERSION})"
    )))
}

/// Refuse une longueur de commentaire excessive, avant toute allocation.
fn checked_comment_len(raw: u32) -> Result<usize> {
    usize::try_from(raw)
        .ok()
        .filter(|&len| len <= MAX_COMMENT_LEN)
        .with_context(|| format!("Commentaire trop long : {raw} bytes"))
}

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
