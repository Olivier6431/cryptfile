//! Coût d'Argon2id demandé par un fichier piégé.

use std::io::Write;

use chacha20::{XChaCha20, cipher::KeyIvInit};

use super::*;
use crate::crypto::envelope::{self, CipherWriter};
use crate::crypto::kdf::{MAX_ITERATIONS, MAX_MEMORY_KIB, MAX_PARALLELISM};

/// Au-delà du plafond habituel, mais dans les bornes absolues.
const HEAVY: KdfParams = KdfParams {
    memory_kib: 1024 * 1024 + 8,
    iterations: 1,
    parallelism: 1,
};

/// Fichier chiffré normal, dont l'en-tête annonce ensuite d'autres réglages.
fn forged(params: &KdfParams) -> Vec<u8> {
    let tmp = TempDir::new().unwrap();
    let (input, enc) = (tmp.path().join("a"), tmp.path().join("b"));
    fs::write(&input, b"secret").unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

    let bytes = fs::read(&enc).unwrap();
    let mut header = Header::read_from(&mut &bytes[..]).unwrap();
    let body = header.encoded_size();
    header.argon2_mem_kib = params.memory_kib;
    header.argon2_iter = params.iterations;
    header.argon2_para = params.parallelism;
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[body..]);
    forged
}

/// Déchiffre `bytes`. `consent` : l'utilisateur accepte le coût annoncé. En cas d'échec, rien ne doit rester sur le disque.
fn open(bytes: &[u8], consent: bool) -> Result<Vec<u8>> {
    let tmp = TempDir::new().unwrap();
    let (enc, dec) = (tmp.path().join("enc"), tmp.path().join("dec"));
    fs::write(&enc, bytes).unwrap();
    let config = DecryptConfig {
        cost: match ensure_usual_cost(&enc) {
            Err(file) if consent => CostPolicy::Accepted(file),
            _ => CostPolicy::Usual,
        },
        ..dec_cfg()
    };
    if let Err(error) = decrypt(&enc, &dec, &config, None) {
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
        return Err(error);
    }
    Ok(fs::read(&dec).unwrap())
}

fn wrap(prefix: &[u8], cipher: Box<XChaCha20>, file: &[u8]) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    CipherWriter::new(&mut bytes, cipher)
        .write_all(file)
        .unwrap();
    bytes
}

fn current_envelope(file: &[u8]) -> Vec<u8> {
    let sealed = envelope::seal(PASSWORD, None).unwrap();
    wrap(&sealed.prefix, sealed.cipher, file)
}

/// Ancienne enveloppe : la clé vient du mot de passe seul, en mode standard.
fn legacy_envelope(file: &[u8]) -> Vec<u8> {
    let (salt, nonce) = ([3u8; 32], [4u8; 24]);
    let master = kdf::derive_master_key(PASSWORD, &salt, &KdfParams::standard()).unwrap();
    let cipher = Box::new(XChaCha20::new((&*master.0).into(), (&nonce).into()));
    wrap(&[&salt[..], &nonce[..]].concat(), cipher, file)
}

#[test]
fn heavy_file_inside_a_deniable_envelope_is_refused() {
    for envelope in [current_envelope, legacy_envelope] {
        // Témoin : l'enveloppe est bien faite, seul le coût change ensuite.
        assert_eq!(
            open(&envelope(&forged(&FAST_PARAMS)), false).unwrap(),
            b"secret"
        );
        let error = open(&envelope(&forged(&HEAVY)), false).unwrap_err();
        assert!(error.is::<crate::crypto::cost::HeavyFile>(), "{error:#}");
    }
}

#[test]
fn absolute_limits_hold_even_with_consent() {
    let params = |memory_kib, iterations, parallelism| KdfParams {
        memory_kib,
        iterations,
        parallelism,
    };
    for refused in [
        params(MAX_MEMORY_KIB + 1, 1, 1),
        params(u32::MAX, 1, 1),
        params(1024, MAX_ITERATIONS + 1, 1),
        params(1024, u32::MAX, 1),
        params(1024, 1, MAX_PARALLELISM + 1),
        params(1024, 1, u32::MAX),
        params(1024, 0, 1),
        params(1024, 1, 0),
        params(8 * MAX_PARALLELISM - 1, 1, MAX_PARALLELISM),
    ] {
        let error = open(&forged(&refused), true).unwrap_err();
        assert!(
            error.to_string().contains("hors limites"),
            "{refused:?} : {error:#}"
        );
    }

    // Aux limites de passes et de parallélisme, un fichier léger s'ouvre toujours.
    let tmp = TempDir::new().unwrap();
    let (input, enc) = (tmp.path().join("a"), tmp.path().join("b"));
    fs::write(&input, b"secret").unwrap();
    let mut config = enc_cfg(Flags::empty());
    config.kdf_params = params(1024, MAX_ITERATIONS, MAX_PARALLELISM);
    encrypt(&input, &enc, &config, None).unwrap();
    assert_eq!(open(&fs::read(&enc).unwrap(), false).unwrap(), b"secret");
}
