//! En-tête forgé : jamais de plantage, et ce qui est accepté est canonique.
#![no_main]

use cryptfile::format::ecc;
use cryptfile::format::header::{Header, MAGIC, MAX_COMMENT_LEN};
use libfuzzer_sys::fuzz_target;

/// Octets de l'en-tête avant la somme de contrôle, hors commentaire.
const FIXED: usize = 195;

fuzz_target!(|data: &[u8]| {
    let _ = Header::from_bytes(data);
    let _ = Header::read_from(&mut &data[..]);

    // Comme un attaquant : identifiant, version et somme de contrôle corrects.
    let mut raw = data.to_vec();
    if raw.len() < FIXED + 32 {
        return;
    }
    raw[..9].copy_from_slice(&MAGIC);
    raw[9..11].copy_from_slice(&2u16.to_le_bytes());
    let comment = u32::from_le_bytes([raw[15], raw[16], raw[17], raw[18]]) as usize;
    if comment <= MAX_COMMENT_LEN && raw.len() >= FIXED + comment + 32 {
        let end = FIXED + comment;
        let checksum = blake3::hash(&raw[..end]);
        raw[end..end + 32].copy_from_slice(checksum.as_bytes());
    }

    let Ok((header, size)) = Header::from_bytes(&raw) else {
        return;
    };
    // Le MAC global porte sur l'en-tête resérialisé : il doit être identique.
    assert_eq!(header.to_bytes().unwrap(), raw[..size]);
    let encoded = ecc::encode_slice(&raw[..size]);
    assert_eq!(Header::read_from(&mut &encoded[..]).unwrap(), header);
    let _ = header.kdf_params().validate();
});
