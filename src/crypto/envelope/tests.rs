use super::*;

fn test_cipher() -> Box<XChaCha20> {
    Box::new(XChaCha20::new(
        (&[0x42u8; 32]).into(),
        (&[0x13u8; 24]).into(),
    ))
}

#[test]
fn writer_reader_roundtrip() {
    let data = b"flux de test pour l'enveloppe deniable";

    let mut encrypted = Vec::new();
    {
        let mut w = CipherWriter::new(&mut encrypted, test_cipher());
        w.write_all(data).unwrap();
        w.flush().unwrap();
    }
    assert_ne!(&encrypted[..], &data[..]); // Bien chiffré.

    let mut r = CipherReader::new(encrypted.as_slice(), test_cipher());
    let mut decrypted = Vec::new();
    r.read_to_end(&mut decrypted).unwrap();
    assert_eq!(&decrypted[..], &data[..]);
}

#[test]
fn keystream_position_survives_split_writes() {
    let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();

    // Écriture en plusieurs morceaux de tailles inégales.
    let mut enc_split = Vec::new();
    {
        let mut w = CipherWriter::new(&mut enc_split, test_cipher());
        w.write_all(&data[..7]).unwrap();
        w.write_all(&data[7..300]).unwrap();
        w.write_all(&data[300..]).unwrap();
    }
    // Écriture d'un seul bloc : keystream identique attendu.
    let mut enc_whole = Vec::new();
    {
        let mut w = CipherWriter::new(&mut enc_whole, test_cipher());
        w.write_all(&data).unwrap();
    }
    assert_eq!(enc_split, enc_whole);
}
