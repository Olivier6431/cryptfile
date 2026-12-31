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
