//! Réparation Reed-Solomon, falsification et erreurs.

use super::*;

// ── Reed-Solomon : réparation réelle de corruption ────────────────────────

/// Taille de l'en-tête encodé d'un fichier .crypt existant.
fn on_disk_header_len(path: &Path) -> usize {
    let bytes = fs::read(path).unwrap();
    let mut cur = std::io::Cursor::new(bytes.as_slice());
    Header::read_from(&mut cur).unwrap().encoded_size()
}

#[test]
fn rs_repairs_corrupted_chunk_transparently() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&input, &data).unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::REED_SOLOMON), None).unwrap();

    // Corrompre le champ ct_len RS-encodé (2 bytes sur 12) ET 4 bytes dans
    // un même bloc RS du ciphertext (capacité maximale par bloc).
    use crate::pipeline::encrypt::CT_LEN_RS_BYTES;
    let header_len = on_disk_header_len(&enc);
    let mut bytes = fs::read(&enc).unwrap();
    bytes[header_len] ^= 0xFF; // 1er byte du ct_len encodé
    bytes[header_len + 5] ^= 0x77; // parité du ct_len
    for offset in [500, 510, 520, 530] {
        bytes[header_len + CT_LEN_RS_BYTES + offset] ^= 0xFF;
    }
    fs::write(&enc, bytes).unwrap();

    // La parité RS répare ; AEAD et MAC global passent sur les bytes réparés.
    let repaired = decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
    assert!(repaired >= 2, "la longueur et les données : {repaired}");
    assert_eq!(fs::read(&dec).unwrap(), data);

    // Juste après un chiffrement, le même défaut protège l'original.
    let config = enc_cfg(Flags::REED_SOLOMON);
    let result = crate::pipeline::verify_encrypted(&input, &enc, &config);
    assert!(format!("{:#}", result.unwrap_err()).contains("déjà abîmé"));
}

#[test]
fn header_corruption_repaired_transparently() {
    // L'en-tête est TOUJOURS RS-encodé, même sans le flag REED_SOLOMON.
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"donnees protegees par RS d'en-tete").unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

    let mut bytes = fs::read(&enc).unwrap();
    bytes[40] ^= 0xFF; // 1 byte dans le premier bloc d'en-tête.
    fs::write(&enc, bytes).unwrap();

    assert_eq!(decrypt(&enc, &dec, &dec_cfg(), None).unwrap(), 1);
    assert_eq!(
        fs::read(&dec).unwrap(),
        b"donnees protegees par RS d'en-tete"
    );
}

// ── Gestion d'erreurs ─────────────────────────────────────────────────────

#[test]
fn wrong_password_detected_fast() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"secret data").unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

    let bad_cfg = DecryptConfig {
        password: Zeroizing::new(b"wrong_password".to_vec()),
        ..Default::default()
    };
    let err = decrypt(&enc, &dec, &bad_cfg, None).unwrap_err();
    assert!(err.to_string().contains("Mot de passe incorrect"));
    // Le fichier de sortie ne doit pas exister.
    assert!(!dec.exists());
}

#[test]
fn tampered_ciphertext_rejected() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"data to protect").unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

    // Modifier un byte du ciphertext (après l'en-tête RS-encodé — une
    // corruption dans l'en-tête serait réparée par la parité RS).
    let header_len = on_disk_header_len(&enc);
    let mut bytes = fs::read(&enc).unwrap();
    bytes[header_len + 4 + 2] ^= 0xFF;
    fs::write(&enc, bytes).unwrap();

    assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());
    assert!(!dec.exists());
}

#[test]
fn truncated_file_rejected() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"data to protect from truncation").unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

    // Tronquer le fichier (retirer le tag + quelques chunks).
    let mut bytes = fs::read(&enc).unwrap();
    bytes.truncate(bytes.len() - 10);
    fs::write(&enc, bytes).unwrap();

    assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());
    assert!(!dec.exists());
}

#[test]
fn forged_header_with_valid_checksum_rejected() {
    // Un attaquant actif peut altérer l'en-tête ET recalculer son checksum
    // (BLAKE3 non clé). Le MAC global keyed doit détecter la falsification.
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"donnees a proteger").unwrap();
    let mut cfg = enc_cfg(Flags::empty());
    cfg.comment = "commentaire original".to_string();
    encrypt(&input, &enc, &cfg, None).unwrap();

    let bytes = fs::read(&enc).unwrap();
    let mut cur = std::io::Cursor::new(bytes.as_slice());
    let mut header = Header::read_from(&mut cur).unwrap();
    let original_encoded_len = header.encoded_size();
    header.comment = "commentaire falsifie".to_string();
    // to_bytes_encoded() recalcule checksum ET parité RS :
    // l'en-tête forgé est "valide" pris isolément.
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[original_encoded_len..]);
    fs::write(&enc, forged).unwrap();

    let err = decrypt(&enc, &dec, &dec_cfg(), None).unwrap_err();
    assert!(
        format!("{err:#}").contains("authentification"),
        "erreur inattendue : {err:#}"
    );
    assert!(!dec.exists());
}

#[test]
fn comment_preserved_after_decrypt() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("plain");
    let enc = tmp.path().join("enc.crypt");
    let dec = tmp.path().join("dec");

    fs::write(&input, b"data").unwrap();
    let mut cfg = enc_cfg(Flags::empty());
    cfg.comment = "Commentaire de test 🔒".to_string();
    encrypt(&input, &enc, &cfg, None).unwrap();

    // Le commentaire est accessible dès la lecture de l'en-tête.
    let enc_file = File::open(&enc).unwrap();
    let mut reader = BufReader::new(enc_file);
    let header = Header::read_from(&mut reader).unwrap();
    assert_eq!(header.comment, "Commentaire de test 🔒");

    decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
    assert_eq!(fs::read(&dec).unwrap(), b"data");
}
