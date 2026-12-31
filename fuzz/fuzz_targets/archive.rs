//! Archive piégée par quelqu'un qui connaît le mot de passe : rien ne doit être
//! écrit hors du dossier de sortie.
#![no_main]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::encrypt::encrypt_stream;
use cryptfile::pipeline::{DecryptConfig, EncryptConfig, check_integrity, decrypt};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

#[derive(Arbitrary, Debug)]
struct Entry {
    /// Chemin composé de morceaux hostiles ou ordinaires.
    parts: [u8; 4],
    link: [u8; 4],
    kind: u8,
    size: u8,
}

#[derive(Arbitrary, Debug)]
struct Input {
    compressed: bool,
    entries: [Entry; 3],
    edit: Option<(u16, u8)>,
    raw: Vec<u8>,
}

/// Profondeur du dossier isolé : plus que le nombre de `..` d'un chemin.
const DEPTH: usize = 6;

const PARTS: [&str; 10] = ["..", ".", "a", "b", "", "/", "out", "canari", "..\\", "a:b"];

fn path(parts: &[u8]) -> Vec<u8> {
    let parts: Vec<_> = parts
        .iter()
        .map(|p| PARTS[*p as usize % PARTS.len()])
        .collect();
    parts.join("/").into_bytes()
}

/// Construit le tar à la main : la crate `tar` refuse d'écrire des chemins piégés.
fn build(input: &Input) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in &input.entries {
        let mut header = tar::Header::new_ustar();
        let name = path(&entry.parts);
        let link = path(&entry.link);
        let bytes = header.as_mut_bytes();
        let n = name.len().min(100);
        bytes[..n].copy_from_slice(&name[..n]);
        let n = link.len().min(100);
        bytes[157..157 + n].copy_from_slice(&link[..n]);
        bytes[156] = b"012345x"[entry.kind as usize % 7];
        header.set_mode(0o644);
        header.set_size(entry.size as u64);
        header.set_cksum();
        out.extend_from_slice(header.as_bytes());
        out.resize(
            out.len() + (entry.size as usize).next_multiple_of(512),
            b'!',
        );
    }
    out.extend_from_slice(&input.raw);
    if let Some((position, mask)) = input.edit {
        if let Some(byte) = out.get_mut(position as usize) {
            *byte ^= mask;
        }
    }
    out
}

/// Dossier isolé, assez profond pour que `..` y reste, avec un fichier témoin.
fn root() -> &'static PathBuf {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        // Nom aléatoire : Windows réutilise les numéros de processus.
        let base = tempfile::Builder::new()
            .prefix("cryptfile-fuzz-")
            .tempdir()
            .unwrap()
            .keep();
        let root = base.join("1/2/3/4/5/6");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("canari"), b"intact").unwrap();
        root
    })
}

fuzz_target!(|input: Input| {
    let root = root();
    let canary = root.join("canari");
    let (file, out) = (root.join("in"), root.join("out"));
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_file(&file);

    let mut flags = Flags::ARCHIVE;
    flags.set(Flags::COMPRESSED, input.compressed);
    let config = EncryptConfig {
        password: Zeroizing::new(b"fuzz".to_vec()),
        flags,
        kdf_params: KdfParams {
            memory_kib: 8,
            iterations: 1,
            parallelism: 1,
        },
        ..Default::default()
    };
    encrypt_stream(&mut &build(&input)[..], &file, &config, None).unwrap();
    let config = DecryptConfig {
        password: Zeroizing::new(b"fuzz".to_vec()),
        ..Default::default()
    };
    let checked = check_integrity(&file, &config, None);
    assert!(!out.exists(), "la vérification a écrit");
    // L'inverse est permis : le système peut refuser un nom ou un lien.
    if decrypt(&file, &out, &config, None).is_ok() {
        assert!(checked.is_ok(), "{checked:?}");
    }

    assert_eq!(fs::read(&canary).unwrap(), b"intact", "canari modifié");
    let found: BTreeSet<_> = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    for name in &found {
        assert!(["canari", "in", "out"].contains(&name.as_str()), "{name}");
    }
    for parent in root.ancestors().skip(1).take(DEPTH) {
        assert_eq!(fs::read_dir(parent).unwrap().count(), 1, "{parent:?}");
    }
});
