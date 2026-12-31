//! Fichier complet modifié : le déchiffrement échoue ou rend le contenu exact.
#![no_main]

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::{Flags, Header};
use cryptfile::pipeline::{DecryptConfig, EncryptConfig, check_integrity, decrypt, encrypt};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

/// Réglages minimaux : on teste la lecture, pas le coût d'Argon2id.
const FAST: KdfParams = KdfParams {
    memory_kib: 8,
    iterations: 1,
    parallelism: 1,
};
const OPTIONS: [Flags; 4] = [
    Flags::PARANOID,
    Flags::REED_SOLOMON,
    Flags::COMPRESSED,
    Flags::PADDED,
];

#[derive(Arbitrary, Debug)]
struct Forged {
    /// Une seule option inversée : en changer plusieurs masque les défauts.
    flag: Option<u8>,
    comment: Option<u8>,
    params: Option<(u32, u32, u32)>,
    argon2_salt: Option<[u8; 32]>,
    nonce: Option<[u8; 24]>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    options: u8,
    /// En-tête réécrit avec une somme de contrôle valide.
    forged: Option<Forged>,
    edits: Vec<(u16, u8)>,
    keep: Option<u16>,
    append: Vec<u8>,
}

struct Seeds {
    dir: PathBuf,
    plain: Vec<u8>,
    files: Vec<Vec<u8>>,
}

fn password() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b"fuzz".to_vec())
}

fn seeds() -> &'static Seeds {
    static SEEDS: OnceLock<Seeds> = OnceLock::new();
    SEEDS.get_or_init(|| {
        // Nom aléatoire : Windows réutilise les numéros de processus.
        let dir = tempfile::Builder::new()
            .prefix("cryptfile-fuzz-")
            .tempdir()
            .unwrap()
            .keep();
        let plain: Vec<u8> = (0..700u32).map(|i| (i * i % 251) as u8).collect();
        let (input, output) = (dir.join("plain"), dir.join("seed"));
        fs::write(&input, &plain).unwrap();
        let files = (0..1 << OPTIONS.len())
            .map(|bits: usize| {
                let flags = (0..OPTIONS.len())
                    .filter(|i| bits >> i & 1 == 1)
                    .map(|i| OPTIONS[i])
                    .collect();
                let config = EncryptConfig {
                    password: password(),
                    flags,
                    kdf_params: FAST,
                    overwrite: true,
                    ..Default::default()
                };
                encrypt(&input, &output, &config, None).unwrap();
                fs::read(&output).unwrap()
            })
            .collect();
        Seeds { dir, plain, files }
    })
}

fn forge(file: &[u8], forged: Forged) -> Vec<u8> {
    let mut header = Header::read_from(&mut &file[..]).unwrap();
    let body = header.encoded_size();
    if let Some(flag) = forged.flag {
        header.flags ^= Flags::from_bits_truncate(1 << (flag % 7));
    }
    if let Some(byte) = forged.comment {
        header.comment = "x".repeat(byte as usize);
    }
    // Réglages hors limites, ou assez petits pour rester rapides.
    let (memory_kib, iterations, parallelism) = forged.params.unwrap_or((8, 1, 1));
    let params = KdfParams {
        memory_kib,
        iterations,
        parallelism,
    };
    if params.validate().is_err() || (params.memory_kib <= 1024 && params.iterations <= 2) {
        header.argon2_mem_kib = params.memory_kib;
        header.argon2_iter = params.iterations;
        header.argon2_para = params.parallelism;
    }
    header.argon2_salt = forged.argon2_salt.unwrap_or(header.argon2_salt);
    header.xchacha_nonce = forged.nonce.unwrap_or(header.xchacha_nonce);
    let mut out = header.to_bytes_encoded().unwrap();
    out.extend_from_slice(&file[body..]);
    out
}

fuzz_target!(|input: Input| {
    let seeds = seeds();
    let original = &seeds.files[input.options as usize % seeds.files.len()];
    let mut file = match input.forged {
        Some(forged) => forge(original, forged),
        None => original.clone(),
    };
    for (position, mask) in input.edits {
        // L'identifiant reste intact : sinon, le déni plausible est essayé et
        // chaque test coûterait 1 Gio.
        let position = position as usize;
        if (9..file.len()).contains(&position) {
            file[position] ^= mask;
        }
    }
    if let Some(keep) = input.keep {
        file.truncate((keep as usize).max(9));
    }
    file.extend_from_slice(&input.append);

    let (path, output) = (seeds.dir.join("in"), seeds.dir.join("out"));
    fs::write(&path, &file).unwrap();
    let config = DecryptConfig {
        password: password(),
        overwrite: true,
        ..Default::default()
    };
    let _ = fs::remove_file(&output);
    let checked = check_integrity(&path, &config, None);
    assert!(!output.exists(), "la vérification a écrit");
    let decrypted = decrypt(&path, &output, &config, None);
    // Le verdict et le vrai déchiffrement doivent toujours être d'accord.
    assert_eq!(
        checked.is_ok(),
        decrypted.is_ok(),
        "{checked:?} / {decrypted:?}"
    );
    match decrypted {
        Ok(_) => {
            assert_eq!(fs::read(&output).unwrap(), seeds.plain);
            // Un en-tête modifié ne doit jamais être accepté.
            let read = |bytes: &[u8]| Header::read_from(&mut &bytes[..]).unwrap();
            assert_eq!(read(&file), read(original), "en-tête falsifié accepté");
        }
        Err(_) => assert!(!output.exists(), "sortie créée malgré l'erreur"),
    }
});
