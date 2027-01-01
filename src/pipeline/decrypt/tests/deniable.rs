//! Déni plausible : ouverture, messages, dégâts et traces laissées par le fichier.
//!
//! Les vrais réglages Argon2id de l'enveloppe sont utilisés par `tests/compat.rs`.

use std::collections::HashSet;

use rand::{RngCore, rngs::OsRng};

use super::*;
use crate::crypto::envelope::{NONCE_LEN, OVERHEAD};
use crate::format::ecc::{self, ENCODED_BYTES};
use crate::format::header::UnsupportedFormat;
use crate::pipeline::encrypt::encrypt_dir;
use crate::pipeline::{Integrity, Unreadable, check_integrity};

fn deniable(flags: Flags) -> EncryptConfig {
    EncryptConfig {
        deniable: true,
        overwrite: true,
        ..enc_cfg(flags)
    }
}

/// Un fichier en déni plausible, et de quoi l'ouvrir après l'avoir modifié.
struct Sample {
    tmp: TempDir,
    data: Vec<u8>,
    bytes: Vec<u8>,
}

impl Sample {
    fn new(len: usize, flags: Flags) -> Self {
        let tmp = TempDir::new().unwrap();
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let (plain, enc) = (tmp.path().join("plain"), tmp.path().join("enc"));
        fs::write(&plain, &data).unwrap();
        encrypt(&plain, &enc, &deniable(flags), None).unwrap();
        let bytes = fs::read(enc).unwrap();
        Self { tmp, data, bytes }
    }

    /// Vérifie puis déchiffre `bytes`. Un échec ne doit laisser aucun fichier.
    fn open(&self, bytes: &[u8], config: &DecryptConfig) -> (Result<Integrity>, Result<usize>) {
        let (enc, dec) = (self.tmp.path().join("enc"), self.tmp.path().join("dec"));
        fs::write(&enc, bytes).unwrap();
        let checked = check_integrity(&enc, config, None);
        let decrypted = decrypt(&enc, &dec, config, None);
        if decrypted.is_ok() {
            assert!(fs::read(&dec).unwrap() == self.data, "contenu faux");
            fs::remove_file(&dec).unwrap();
        }
        // `plain` et `enc` seulement.
        assert_eq!(fs::read_dir(self.tmp.path()).unwrap().count(), 2);
        (checked, decrypted)
    }
}

#[test]
fn every_option_is_kept_across_several_blocks() {
    let all = Flags::PARANOID | Flags::REED_SOLOMON | Flags::COMPRESSED;
    for flags in [Flags::empty(), all] {
        for len in [0, 1024 * 1024 + 1] {
            let sample = Sample::new(len, flags);
            let (checked, repaired) = sample.open(&sample.bytes, &dec_cfg());
            assert_eq!(checked.unwrap(), Integrity::Intact);
            assert_eq!(repaired.unwrap(), 0);
        }
    }
}

/// Une cause plus précise dirait à un tiers que le fichier vient de cryptfile.
#[test]
fn every_refusal_gives_the_same_understandable_message() {
    let sample = Sample::new(100, Flags::empty());
    let wrong = DecryptConfig {
        password: Zeroizing::new(b"autre".to_vec()),
        ..dec_cfg()
    };
    let mut damaged = sample.bytes.clone();
    damaged[0] ^= 1;
    let mut random = vec![0; sample.bytes.len()];
    OsRng.fill_bytes(&mut random);

    for (bytes, config) in [
        (&sample.bytes, &wrong),
        (&damaged, &dec_cfg()),
        (&random, &dec_cfg()),
    ] {
        let (checked, decrypted) = sample.open(bytes, config);
        for error in [checked.unwrap_err(), decrypted.unwrap_err()] {
            // Rien ne prouve que le fichier est abîmé.
            assert!(!error.is::<Unreadable>());
            let shown = format!("{error:#}");
            assert!(
                shown.starts_with("Mot de passe ou fichier-clé incorrect"),
                "{shown}"
            );
            for jargon in ["magic", "enveloppe", "keyfile"] {
                assert!(!shown.contains(jargon), "{shown}");
            }
        }
    }
}

#[test]
fn a_file_too_short_for_cryptfile_says_so() {
    let sample = Sample::new(0, Flags::empty());
    for len in [0, 1, 7, 8, OVERHEAD, OVERHEAD + ENCODED_BYTES] {
        let (checked, decrypted) = sample.open(&sample.bytes[..len], &dec_cfg());
        for error in [checked.unwrap_err(), decrypted.unwrap_err()] {
            assert!(!error.is::<Unreadable>());
            let shown = format!("{error:#}");
            assert!(shown.starts_with("Ce n'est pas un fichier cryptfile"));
            assert!(!shown.contains("buffer"), "{shown}");
        }
    }
}

/// Le verdict de **Vérifier** dépend de l'endroit abîmé, et suit le déchiffrement.
#[test]
fn one_damaged_byte_is_repaired_or_refused_everywhere() {
    const TAG: usize = 32;
    for flags in [Flags::empty(), Flags::REED_SOLOMON] {
        let sample = Sample::new(20, flags);
        let (end, size) = (sample.bytes.len() - TAG, sample.bytes.len());
        let header_end = OVERHEAD + 2 * ENCODED_BYTES;
        // Sel et nonce : chaque essai dérive aussi l'ancienne enveloppe, d'où l'extrait.
        let prefix = [0, OVERHEAD - NONCE_LEN, OVERHEAD - 1];
        let edges = [header_end - 1, header_end, end - 1, end, size - 1];
        let sampled = (OVERHEAD..size).step_by(5);
        for at in prefix.into_iter().chain(edges).chain(sampled) {
            let mut bytes = sample.bytes.clone();
            bytes[at] ^= 0x55;
            let (checked, decrypted) = sample.open(&bytes, &dec_cfg());
            let in_header = (OVERHEAD..header_end).contains(&at);
            let in_blocks = (header_end..end).contains(&at);
            let repairable = in_header || (in_blocks && flags == Flags::REED_SOLOMON);
            if repairable {
                assert_eq!(checked.unwrap(), Integrity::Repairable { blocks: 1 });
                assert_eq!(decrypted.unwrap(), 1, "octet {at}");
            } else {
                assert!(decrypted.is_err(), "octet {at}");
                assert_eq!(checked.unwrap_err().is::<Unreadable>(), at >= OVERHEAD);
            }
        }
    }
}

#[test]
fn a_shortened_or_extended_file_is_refused() {
    let sample = Sample::new(300, Flags::REED_SOLOMON);
    let size = sample.bytes.len();
    for len in (OVERHEAD + ENCODED_BYTES + 1..size).step_by(7) {
        assert!(sample.open(&sample.bytes[..len], &dec_cfg()).1.is_err());
    }
    for extra in [1, ENCODED_BYTES, 512] {
        let mut bytes = sample.bytes.clone();
        bytes.resize(size + extra, 0);
        assert!(sample.open(&bytes, &dec_cfg()).1.is_err());
    }
}

/// Permet un futur format, sans qu'une ancienne version le dise abîmé.
#[test]
fn a_newer_format_inside_the_envelope_is_not_called_damaged() {
    const VERSION_AT: usize = 9;
    let sample = Sample::new(50, Flags::empty());
    // Le chiffrement par flux et Reed-Solomon sont linéaires : 2 devient 3.
    let mut change = [0; 2 * ecc::DATA_BYTES];
    change[VERSION_AT] = 2 ^ 3;
    let mut bytes = sample.bytes.clone();
    for (byte, change) in bytes[OVERHEAD..].iter_mut().zip(ecc::encode_slice(&change)) {
        *byte ^= change;
    }
    let (checked, decrypted) = sample.open(&bytes, &dec_cfg());
    for error in [checked.unwrap_err(), decrypted.unwrap_err()] {
        assert!(error.is::<UnsupportedFormat>(), "{error:#}");
        assert!(!error.is::<Unreadable>());
    }
}

/// Blocs Reed-Solomon valides à n'importe quelle position de `bytes`.
fn visible_blocks(bytes: &[u8]) -> usize {
    let blocks = bytes.windows(ENCODED_BYTES);
    let valid = |b: &[u8]| {
        ecc::decode_slice(b)
            .is_ok_and(|d| d.repaired_blocks.is_empty() && d.corrupt_blocks.is_empty())
    };
    blocks.filter(|block| valid(block)).count()
}

#[test]
fn no_structure_is_visible_in_the_bytes() {
    let sample = Sample::new(5000, Flags::REED_SOLOMON);
    assert_eq!(visible_blocks(&sample.bytes), 0);
    assert!(!sample.bytes.windows(MAGIC.len()).any(|w| w == MAGIC));

    // Le même contrôle reconnaît un fichier ordinaire.
    let (plain, enc) = (sample.tmp.path().join("plain"), sample.tmp.path().join("e"));
    encrypt(&plain, &enc, &enc_cfg(Flags::REED_SOLOMON), None).unwrap();
    assert!(visible_blocks(&fs::read(enc).unwrap()) > 30);
}

/// Limite connue, décrite dans `deni-plausible.md` : les réglages que l'interface signale
/// donnent une taille reconnaissable, et pas les autres.
///
/// Si ce test échoue après un changement de format, l'avertissement de l'interface
/// (`Options::size_clue`) et la documentation sont à revoir.
#[test]
fn only_the_announced_settings_give_a_recognizable_size() {
    const TAR_BLOCK: u64 = 512;
    let tmp = TempDir::new().unwrap();
    let (input, output) = (tmp.path().join("d"), tmp.path().join("e"));
    fs::create_dir(&input).unwrap();
    for (is_dir, flags, modulus, recognizable) in [
        (false, Flags::REED_SOLOMON, ENCODED_BYTES as u64, true),
        (true, Flags::empty(), TAR_BLOCK, true),
        (false, Flags::empty(), ENCODED_BYTES as u64, false),
        (true, Flags::COMPRESSED, TAR_BLOCK, false),
    ] {
        let sizes: HashSet<u64> = (0..12)
            .map(|i| {
                // Peu compressible, et de longueur variable.
                let mut data = vec![0; 1000 + 97 * i];
                OsRng.fill_bytes(&mut data);
                let file = input.join("f");
                fs::write(&file, data).unwrap();
                let config = deniable(flags);
                if is_dir {
                    encrypt_dir(&input, &output, &config, None).unwrap();
                } else {
                    encrypt(&file, &output, &config, None).unwrap();
                }
                fs::metadata(&output).unwrap().len() % modulus
            })
            .collect();
        assert_eq!(sizes.len() == 1, recognizable, "{is_dir} {flags:?}");
    }
}
