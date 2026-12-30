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

use anyhow::Result;
use reed_solomon::{Decoder, Encoder};
use std::sync::OnceLock;

pub const DATA_BYTES: usize = 128;
pub const PARITY_BYTES: usize = 8;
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
pub fn encode_block(data: &[u8; DATA_BYTES]) -> [u8; ENCODED_BYTES] {
    let encoded = encoder().encode(data);
    let mut out = [0u8; ENCODED_BYTES];
    out.copy_from_slice(&encoded);
    out
}

/// Vérifie qu'un bloc RS de 136 bytes est intègre (syndromes nuls).
pub fn verify_block(encoded: &[u8; ENCODED_BYTES]) -> bool {
    !decoder().is_corrupted(encoded)
}

/// Reconstruit les 128 bytes originaux depuis un bloc de 136 bytes.
///
/// `erasures` : indices (0..136) des bytes connus comme corrompus ou manquants.
/// Capacité : 2·erreurs_inconnues + erasures_connues ≤ 8, soit jusqu'à
/// 8 bytes effacés si toutes les positions sont connues.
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
        if pos >= ENCODED_BYTES {
            anyhow::bail!("Position d'erasure invalide : {pos} >= {ENCODED_BYTES}");
        }
        positions.push(pos as u8);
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
pub fn repair_block(encoded: &[u8; ENCODED_BYTES]) -> Option<[u8; DATA_BYTES]> {
    let corrected = decoder().correct(encoded, None).ok()?;
    let mut out = [0u8; DATA_BYTES];
    out.copy_from_slice(corrected.data());
    Some(out)
}

// ─── Messages courts (ct_len des chunks) ─────────────────────────────────────

/// Encode un message court (≤ 247 bytes) avec 8 bytes de parité.
///
/// Utilisé pour les champs de longueur `ct_len` (4 bytes → 12 bytes) quand
/// le flag Reed-Solomon est actif : même capacité de correction que les
/// blocs de données (4 bytes à positions inconnues).
pub fn encode_short(data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() + PARITY_BYTES <= 255);
    encoder().encode(data).to_vec()
}

/// Décode un message court produit par [`encode_short`].
///
/// Retourne `(données, réparé)` ; erreur si le codeword est irréparable.
pub fn decode_short(encoded: &[u8]) -> Result<(Vec<u8>, bool)> {
    let data_len = encoded.len().saturating_sub(PARITY_BYTES);
    if !decoder().is_corrupted(encoded) {
        return Ok((encoded[..data_len].to_vec(), false));
    }
    let corrected = decoder()
        .correct(encoded, None)
        .map_err(|e| anyhow::anyhow!("Message court RS irréparable : {e:?}"))?;
    Ok((corrected.data().to_vec(), true))
}

// ─── Opérations sur un stream ─────────────────────────────────────────────────

/// Encode un slice de bytes de longueur quelconque.
///
/// Découpe en blocs de 128 bytes ; le dernier bloc est zero-paddé si nécessaire.
/// La sortie a une longueur multiple de `ENCODED_BYTES` (136).
///
/// La longueur originale doit être sauvegardée séparément (dans le Header)
/// pour tronquer correctement après décodage.
pub fn encode_slice(data: &[u8]) -> Vec<u8> {
    let num_blocks = data.len().div_ceil(DATA_BYTES);
    let mut out = Vec::with_capacity(num_blocks * ENCODED_BYTES);

    for chunk in data.chunks(DATA_BYTES) {
        // Padder le dernier bloc si incomplet.
        let mut block = [0u8; DATA_BYTES];
        block[..chunk.len()].copy_from_slice(chunk);
        out.extend_from_slice(&encode_block(&block));
    }

    out
}

/// Décode un slice RS-encodé, en réparant les blocs corrompus quand c'est possible.
///
/// `encoded` doit être un multiple de `ENCODED_BYTES` (136).
/// Chaque bloc dont la parité est incohérente passe par [`repair_block`]
/// (correction jusqu'à 2 bytes, positions inconnues). Les blocs réparés sont
/// listés dans `repaired_blocks` ; ceux qui restent irréparables gardent leurs
/// bytes bruts et sont listés dans `corrupt_blocks` (l'AEAD tranchera).
///
/// Pour tronquer au bon endroit, utiliser la longueur originale stockée dans le Header.
pub struct DecodeResult {
    /// Bytes décodés (potentiellement zero-paddés sur le dernier bloc).
    pub data: Vec<u8>,
    /// Indices des blocs corrompus qui ont pu être réparés.
    pub repaired_blocks: Vec<usize>,
    /// Indices des blocs corrompus irréparables (bytes bruts conservés).
    pub corrupt_blocks: Vec<usize>,
}

pub fn decode_slice(encoded: &[u8]) -> Result<DecodeResult> {
    if !encoded.len().is_multiple_of(ENCODED_BYTES) {
        anyhow::bail!(
            "Longueur RS invalide : {} n'est pas un multiple de {}",
            encoded.len(),
            ENCODED_BYTES
        );
    }

    let num_blocks = encoded.len() / ENCODED_BYTES;
    let mut data = Vec::with_capacity(num_blocks * DATA_BYTES);
    let mut repaired_blocks = Vec::new();
    let mut corrupt_blocks = Vec::new();

    for (block_idx, chunk) in encoded.chunks_exact(ENCODED_BYTES).enumerate() {
        let block: &[u8; ENCODED_BYTES] = chunk.try_into().unwrap();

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
mod tests {
    use super::*;

    fn sample_block() -> [u8; DATA_BYTES] {
        let mut b = [0u8; DATA_BYTES];
        for (i, v) in b.iter_mut().enumerate() {
            *v = i as u8;
        }
        b
    }

    // ── Bloc ─────────────────────────────────────────────────────────────────

    #[test]
    fn encode_block_adds_parity_bytes() {
        let encoded = encode_block(&sample_block());
        // Les 128 premiers bytes sont inchangés.
        assert_eq!(&encoded[..DATA_BYTES], &sample_block());
        // Les 8 derniers sont les bytes de parité (non nuls en général).
        assert_eq!(encoded.len(), ENCODED_BYTES);
    }

    #[test]
    fn verify_block_accepts_valid() {
        let encoded = encode_block(&sample_block());
        assert!(verify_block(&encoded));
    }

    #[test]
    fn verify_block_rejects_tampered() {
        let mut encoded = encode_block(&sample_block());
        encoded[0] ^= 0xFF;
        assert!(!verify_block(&encoded));
    }

    #[test]
    fn decode_block_no_erasures_roundtrip() {
        let original = sample_block();
        let encoded = encode_block(&original);
        let decoded = decode_block(&encoded, &[]).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_block_repairs_up_to_8_erasures() {
        let original = sample_block();
        let mut encoded = encode_block(&original);

        // Effacer 8 bytes (dans les données + parité) — limite max de RS(128,8).
        let erasures: Vec<usize> = (0..8).collect();
        for &pos in &erasures {
            encoded[pos] = 0xFF; // Corruption simulée.
        }

        let decoded = decode_block(&encoded, &erasures).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_block_fails_with_too_many_erasures() {
        let encoded = encode_block(&sample_block());
        let erasures: Vec<usize> = (0..9).collect(); // 9 > 8
        assert!(decode_block(&encoded, &erasures).is_err());
    }

    // ── Stream ────────────────────────────────────────────────────────────────

    #[test]
    fn encode_slice_output_is_multiple_of_136() {
        let data = vec![0x42u8; 300]; // Pas un multiple de 128.
        let encoded = encode_slice(&data);
        assert_eq!(encoded.len() % ENCODED_BYTES, 0);
        assert_eq!(encoded.len(), 3 * ENCODED_BYTES); // ceil(300/128) = 3 blocs.
    }

    #[test]
    fn decode_slice_roundtrip_exact_multiple() {
        let data = vec![0xABu8; 256]; // Exactement 2 blocs.
        let encoded = encode_slice(&data);
        let result = decode_slice(&encoded).unwrap();
        assert!(result.corrupt_blocks.is_empty());
        assert_eq!(&result.data[..256], &data[..]);
    }

    #[test]
    fn decode_slice_repairs_single_byte_corruption() {
        let data = vec![0x11u8; 128];
        let mut encoded = encode_slice(&data);
        encoded[0] ^= 0xFF; // Corrompre 1 byte du bloc 0.
        let result = decode_slice(&encoded).unwrap();
        assert_eq!(result.repaired_blocks, vec![0]);
        assert!(result.corrupt_blocks.is_empty());
        assert_eq!(&result.data[..128], &data[..]); // Données restaurées.
    }

    #[test]
    fn decode_slice_repairs_four_byte_corruption() {
        // 4 bytes à positions inconnues = capacité maximale (2·v ≤ 8).
        let data: Vec<u8> = (0..128).map(|i| i as u8).collect();
        let mut encoded = encode_slice(&data);
        encoded[10] ^= 0xA5;
        encoded[77] ^= 0x3C;
        encoded[100] ^= 0x01;
        encoded[131] ^= 0xEE; // Dans la parité elle-même.
        let result = decode_slice(&encoded).unwrap();
        assert_eq!(result.repaired_blocks, vec![0]);
        assert!(result.corrupt_blocks.is_empty());
        assert_eq!(&result.data[..128], &data[..]);
    }

    #[test]
    fn decode_slice_flags_unrepairable_block() {
        let data = vec![0x11u8; 128];
        let mut encoded = encode_slice(&data);
        // Corruption massive, bien au-delà de la capacité de correction (4).
        for i in (0..120).step_by(4) {
            encoded[i] ^= 0xFF;
        }
        let result = decode_slice(&encoded).unwrap();
        assert!(result.repaired_blocks.is_empty());
        assert_eq!(result.corrupt_blocks, vec![0]);
    }

    #[test]
    fn decode_slice_rejects_invalid_length() {
        let bad = vec![0u8; 100]; // Pas un multiple de 136.
        assert!(decode_slice(&bad).is_err());
    }

    // ── Messages courts ───────────────────────────────────────────────────────

    #[test]
    fn short_roundtrip() {
        let data = 1_048_576u32.to_le_bytes();
        let encoded = encode_short(&data);
        assert_eq!(encoded.len(), 4 + PARITY_BYTES);
        let (decoded, repaired) = decode_short(&encoded).unwrap();
        assert_eq!(&decoded[..], &data[..]);
        assert!(!repaired);
    }

    #[test]
    fn short_repairs_corruption() {
        let data = 42u32.to_le_bytes();
        let mut encoded = encode_short(&data);
        // 4 bytes corrompus sur 12 — dont la totalité des données utiles.
        encoded[0] ^= 0xFF;
        encoded[1] ^= 0xAA;
        encoded[2] ^= 0x55;
        encoded[3] ^= 0x0F;
        let (decoded, repaired) = decode_short(&encoded).unwrap();
        assert_eq!(&decoded[..], &data[..]);
        assert!(repaired);
    }

    #[test]
    fn empty_input_gives_empty_output() {
        let encoded = encode_slice(&[]);
        assert!(encoded.is_empty());
        let result = decode_slice(&encoded).unwrap();
        assert!(result.data.is_empty());
        assert!(result.corrupt_blocks.is_empty());
    }
}
