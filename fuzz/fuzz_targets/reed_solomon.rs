//! Reed-Solomon : jamais de plantage, et jusqu'à 4 octets abîmés par bloc sont
//! toujours réparés.
#![no_main]

use arbitrary::Arbitrary;
use cryptfile::format::ecc::{self, DATA_BYTES, ENCODED_BYTES, PARITY_BYTES};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    /// Quatre erreurs au plus : position et masque.
    errors: [(u8, u8); 4],
    length: [u8; 4],
    data: &'a [u8],
}

fuzz_target!(|input: Input| {
    // Octets quelconques, comme dans un fichier piégé.
    let whole = input.data.len() / ENCODED_BYTES * ENCODED_BYTES;
    let decoded = ecc::decode_slice(&input.data[..whole]).unwrap();
    assert_eq!(decoded.data.len(), whole / ENCODED_BYTES * DATA_BYTES);
    if let Some(field) = input.data.first_chunk::<{ 4 + PARITY_BYTES }>() {
        let _ = ecc::decode_short(field);
    }

    // Bloc valide puis abîmé.
    let mut block = [0u8; DATA_BYTES];
    let n = input.data.len().min(DATA_BYTES);
    block[..n].copy_from_slice(&input.data[..n]);
    let mut encoded = ecc::encode_block(&block);
    for (position, mask) in input.errors {
        encoded[position as usize % ENCODED_BYTES] ^= mask;
    }
    let decoded = ecc::decode_slice(&encoded).unwrap();
    assert_eq!(decoded.data, block);
    assert!(decoded.corrupt_blocks.is_empty());

    let mut short = ecc::encode_short(&input.length);
    for (position, mask) in input.errors {
        let position = position as usize % short.len();
        short[position] ^= mask;
    }
    assert_eq!(ecc::decode_short(&short).unwrap().0, input.length);
});
