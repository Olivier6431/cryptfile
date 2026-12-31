//! Reed-Solomon sur les blocs de données (optionnel) et l'en-tête (toujours).
//!
//! Schéma RS(128, 8) : 128 bytes de données → 136 bytes (+ 8 bytes de parité).
//! Décodeur algébrique (Berlekamp-Massey) avec localisation des erreurs :
//!
//! - **Encode** : ajoute 8 bytes de parité à chaque bloc de 128 bytes.
//! - **Verify** : vérifie qu'un bloc de 136 bytes est cohérent (syndromes).
//! - **Repair** : localise et corrige jusqu'à **4 bytes** corrompus par bloc,
//!   positions inconnues (2·v ≤ 8) — même capacité que Picocrypt.
//! - **Decode** : jusqu'à 8 bytes si leurs positions sont connues (erasures).
//!
//! Une mis-correction (théoriquement possible au-delà de 4 erreurs) est sans
//! danger : le checksum d'en-tête, l'AEAD par chunk et le MAC global keyed
//! valident systématiquement le résultat en aval.
//!
//! Pour les streams : les données sont découpées en blocs de 128 bytes,
//! le dernier bloc est zero-paddé si nécessaire. L'appelant doit conserver
//! la longueur originale (stockée dans le Header) pour tronquer après décodage.

use anyhow::{Context, Result};
use reed_solomon::{Decoder, Encoder};
use std::sync::OnceLock;

/// Octets de données par bloc.
pub const DATA_BYTES: usize = 128;
/// Octets de parité ajoutés à chaque bloc.
pub const PARITY_BYTES: usize = 8;
/// Taille d'un bloc encodé.
pub const ENCODED_BYTES: usize = DATA_BYTES + PARITY_BYTES; // 136

// ─── Instances en singleton (évite de recalculer le polynôme générateur) ─────

fn encoder() -> &'static Encoder {
    static INSTANCE: OnceLock<Encoder> = OnceLock::new();
    INSTANCE.get_or_init(|| Encoder::new(PARITY_BYTES))
}

fn decoder() -> &'static Decoder {
    static INSTANCE: OnceLock<Decoder> = OnceLock::new();
    INSTANCE.get_or_init(|| Decoder::new(PARITY_BYTES))
}

// ─── Opérations sur un bloc ───────────────────────────────────────────────────

/// Encode 128 bytes → 136 bytes en ajoutant 8 bytes de parité RS.
///
/// L'encodage est systématique : les 128 premiers bytes sont les données brutes.
#[must_use]
pub fn encode_block(data: &[u8; DATA_BYTES]) -> [u8; ENCODED_BYTES] {
    let encoded = encoder().encode(data);
    let mut out = [0u8; ENCODED_BYTES];
    out.copy_from_slice(&encoded);
    out
}

/// Vérifie qu'un bloc RS de 136 bytes est intègre (syndromes nuls).
#[must_use]
pub fn verify_block(encoded: &[u8; ENCODED_BYTES]) -> bool {
    !decoder().is_corrupted(encoded)
}

/// Reconstruit les 128 bytes originaux depuis un bloc de 136 bytes.
///
/// `erasures` : indices (0..136) des bytes connus comme corrompus ou manquants.
/// Capacité : `2·erreurs_inconnues + erasures_connues ≤ 8`, soit jusqu'à
/// 8 bytes effacés si toutes les positions sont connues.
///
/// # Errors
///
/// Échoue si `erasures` est trop longue ou invalide, ou si le bloc est trop abîmé.
pub fn decode_block(encoded: &[u8; ENCODED_BYTES], erasures: &[usize]) -> Result<[u8; DATA_BYTES]> {
    if erasures.len() > PARITY_BYTES {
        anyhow::bail!(
            "Trop d'erasures ({} > {}), impossible de reconstruire",
            erasures.len(),
            PARITY_BYTES
        );
    }
    let mut positions = Vec::with_capacity(erasures.len());
    for &pos in erasures {
        match u8::try_from(pos) {
            Ok(position) if pos < ENCODED_BYTES => positions.push(position),
            _ => anyhow::bail!("Position d'erasure invalide : {pos} >= {ENCODED_BYTES}"),
        }
    }

    let corrected = decoder()
        .correct(encoded, Some(&positions))
        .map_err(|e| anyhow::anyhow!("Reconstruction RS échouée : {e:?}"))?;

    let mut out = [0u8; DATA_BYTES];
    out.copy_from_slice(corrected.data());
    Ok(out)
}

/// Répare un bloc corrompu sans connaître les positions des erreurs.
///
/// Localisation algébrique (Berlekamp-Massey) : jusqu'à 4 bytes corrompus
/// par bloc (2·v ≤ 8 bytes de parité). Retourne `None` si le bloc est
/// trop endommagé pour être décodé.
#[must_use]
pub fn repair_block(encoded: &[u8; ENCODED_BYTES]) -> Option<[u8; DATA_BYTES]> {
    let corrected = decoder().correct(encoded, None).ok()?;
    let mut out = [0u8; DATA_BYTES];
    out.copy_from_slice(corrected.data());
    Some(out)
}

// ─── Messages courts (ct_len des chunks) ─────────────────────────────────────

/// Taille maximale d'un message court : un bloc RS compte au plus 255 bytes.
const MAX_SHORT_BYTES: usize = 255 - PARITY_BYTES;

/// Encode un message court (≤ 247 bytes) avec 8 bytes de parité.
///
/// Utilisé pour les champs de longueur `ct_len` (4 bytes → 12 bytes) quand
/// le flag Reed-Solomon est actif : même capacité de correction que les
/// blocs de données (4 bytes à positions inconnues).
#[must_use]
pub fn encode_short(data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= MAX_SHORT_BYTES);
    encoder().encode(data).to_vec()
}

/// Décode un message court produit par [`encode_short`].
///
/// Retourne `(données, réparé)` ; erreur si le codeword est irréparable.
///
/// # Errors
///
/// Échoue si le message est tronqué ou irréparable.
pub fn decode_short(encoded: &[u8]) -> Result<(Vec<u8>, bool)> {
    let (data, _) = encoded
        .split_last_chunk::<PARITY_BYTES>()
        .context("Message court RS tronqué")?;
    if !decoder().is_corrupted(encoded) {
        return Ok((data.to_vec(), false));
    }
    let corrected = decoder()
        .correct(encoded, None)
        .map_err(|e| anyhow::anyhow!("Message court RS irréparable : {e:?}"))?;
    Ok((corrected.data().to_vec(), true))
}

// ─── Opérations sur un stream ─────────────────────────────────────────────────

/// Taille de `data_len` bytes une fois encodés par [`encode_slice`].
pub(crate) fn encoded_len(data_len: usize) -> usize {
    data_len.div_ceil(DATA_BYTES).saturating_mul(ENCODED_BYTES)
}

/// Encode un slice de bytes de longueur quelconque.
///
/// Découpe en blocs de 128 bytes ; le dernier bloc est zero-paddé si nécessaire.
/// La sortie a une longueur multiple de `ENCODED_BYTES` (136).
///
/// La longueur originale doit être sauvegardée séparément (dans le Header)
/// pour tronquer correctement après décodage.
#[must_use]
pub fn encode_slice(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(data.len()));

    let (blocks, rest) = data.as_chunks::<DATA_BYTES>();
    for block in blocks {
        out.extend_from_slice(&encode_block(block));
    }
    if !rest.is_empty() {
        // Padder le dernier bloc, incomplet.
        let mut block = [0u8; DATA_BYTES];
        block.iter_mut().zip(rest).for_each(|(b, r)| *b = *r);
        out.extend_from_slice(&encode_block(&block));
    }

    out
}

/// Résultat de [`decode_slice`].
pub struct DecodeResult {
    /// Bytes décodés (potentiellement zero-paddés sur le dernier bloc).
    pub data: Vec<u8>,
    /// Indices des blocs corrompus qui ont pu être réparés.
    pub repaired_blocks: Vec<usize>,
    /// Indices des blocs corrompus irréparables (bytes bruts conservés).
    pub corrupt_blocks: Vec<usize>,
}

/// Décode un slice RS-encodé, en réparant les blocs corrompus quand c'est possible.
///
/// `encoded` doit être un multiple de `ENCODED_BYTES` (136).
/// Chaque bloc dont la parité est incohérente passe par [`repair_block`]
/// (correction jusqu'à 4 bytes, positions inconnues). Les blocs réparés sont
/// listés dans `repaired_blocks` ; ceux qui restent irréparables gardent leurs
/// bytes bruts et sont listés dans `corrupt_blocks` (l'AEAD tranchera).
///
/// Pour tronquer au bon endroit, utiliser la longueur originale stockée dans le Header.
///
/// # Errors
///
/// Échoue si la longueur n'est pas un multiple de `ENCODED_BYTES`. Un bloc
/// irréparable n'est pas une erreur.
pub fn decode_slice(encoded: &[u8]) -> Result<DecodeResult> {
    let (blocks, rest) = encoded.as_chunks::<ENCODED_BYTES>();
    if !rest.is_empty() {
        anyhow::bail!(
            "Longueur RS invalide : {} n'est pas un multiple de {}",
            encoded.len(),
            ENCODED_BYTES
        );
    }

    let mut data = Vec::with_capacity(blocks.len().saturating_mul(DATA_BYTES));
    let mut repaired_blocks = Vec::new();
    let mut corrupt_blocks = Vec::new();

    for (block_idx, block) in blocks.iter().enumerate() {
        if verify_block(block) {
            data.extend_from_slice(&block[..DATA_BYTES]);
        } else if let Some(repaired) = repair_block(block) {
            repaired_blocks.push(block_idx);
            data.extend_from_slice(&repaired);
        } else {
            corrupt_blocks.push(block_idx);
            data.extend_from_slice(&block[..DATA_BYTES]);
        }
    }

    Ok(DecodeResult {
        data,
        repaired_blocks,
        corrupt_blocks,
    })
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
