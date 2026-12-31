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
    let mut h = empty_comment_header();
    h.comment = "B".repeat(MAX_COMMENT_LEN + 1);
    assert!(h.to_bytes().is_err());
}
