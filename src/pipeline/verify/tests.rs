mod deletion;
mod partial;
mod races;
mod settings;

use super::*;
use crate::crypto::kdf::KdfParams;
use crate::format::header::Header;
use crate::pipeline::encrypt::{encrypt, encrypt_dir};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn config(flags: Flags) -> EncryptConfig {
    EncryptConfig {
        password: Zeroizing::new(b"mot de passe".to_vec()),
        flags,
        kdf_params: KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        },
        ..Default::default()
    }
}

const VARIANTS: [Flags; 4] = [
    Flags::empty(),
    Flags::COMPRESSED,
    Flags::PADDED.union(Flags::REED_SOLOMON),
    Flags::PARANOID,
];

/// Plus d'un bloc, pour couvrir la frontière de 1 Mio.
fn sample() -> Vec<u8> {
    (0..1_500_000u32).map(|i| (i % 251) as u8).collect()
}

fn sample_dir(root: &Path) -> PathBuf {
    let dir = root.join("dossier");
    fs::create_dir_all(dir.join("sous").join("vide")).unwrap();
    fs::write(dir.join("a.txt"), b"fichier A").unwrap();
    fs::write(dir.join("sous").join("b.bin"), sample()).unwrap();
    // Nom de plus de 100 octets : extension GNU du format tar.
    fs::write(dir.join("n".repeat(150)), b"long").unwrap();
    dir
}

#[test]
fn file_is_accepted_then_any_difference_is_refused() {
    for flags in VARIANTS {
        let tmp = TempDir::new().unwrap();
        let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
        fs::write(&source, sample()).unwrap();
        encrypt(&source, &enc, &config(flags), None).unwrap();
        verify_encrypted(&source, &enc, &config(flags)).unwrap();

        let mut changed = sample();
        changed[1_200_000] ^= 1;
        fs::write(&source, changed).unwrap();
        assert!(verify_encrypted(&source, &enc, &config(flags)).is_err());
    }
}

#[test]
fn corrupted_or_truncated_output_is_refused() {
    let tmp = TempDir::new().unwrap();
    let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&source, sample()).unwrap();
    encrypt(&source, &enc, &config(Flags::empty()), None).unwrap();
    let good = fs::read(&enc).unwrap();

    let mut bad = good.clone();
    let middle = bad.len() / 2;
    bad[middle] ^= 1;
    for bytes in [&bad[..], &good[..good.len() - 1], &[]] {
        fs::write(&enc, bytes).unwrap();
        assert!(verify_encrypted(&source, &enc, &config(Flags::empty())).is_err());
    }
}

#[test]
fn wrong_password_is_refused() {
    let tmp = TempDir::new().unwrap();
    let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&source, b"x").unwrap();
    encrypt(&source, &enc, &config(Flags::empty()), None).unwrap();
    let other = EncryptConfig {
        password: Zeroizing::new(b"autre".to_vec()),
        ..config(Flags::empty())
    };
    assert!(verify_encrypted(&source, &enc, &other).is_err());
}

#[test]
fn directory_is_accepted_then_any_difference_is_refused() {
    for flags in VARIANTS {
        let tmp = TempDir::new().unwrap();
        let dir = sample_dir(tmp.path());
        let enc = tmp.path().join("d.crypt");
        encrypt_dir(&dir, &enc, &config(flags), None).unwrap();
        let verify = || verify_encrypted(&dir, &enc, &config(flags));
        verify().unwrap();

        // Fichier ajouté après le chiffrement : il serait perdu.
        fs::write(dir.join("sous").join("nouveau"), b"!").unwrap();
        assert!(format!("{:#}", verify().unwrap_err()).contains("Absent de l'archive"));
        fs::remove_file(dir.join("sous").join("nouveau")).unwrap();
        verify().unwrap();

        // Contenu modifié, même taille.
        fs::write(dir.join("a.txt"), b"fichier B").unwrap();
        assert!(format!("{:#}", verify().unwrap_err()).contains("Diffère"));
    }
}

#[test]
fn corrupted_directory_archive_is_refused() {
    let tmp = TempDir::new().unwrap();
    let dir = sample_dir(tmp.path());
    let enc = tmp.path().join("d.crypt");
    encrypt_dir(&dir, &enc, &config(Flags::empty()), None).unwrap();
    let mut bytes = fs::read(&enc).unwrap();
    *bytes.last_mut().unwrap() ^= 1; // MAC global faux, contenu identique.
    fs::write(&enc, bytes).unwrap();
    assert!(verify_encrypted(&dir, &enc, &config(Flags::empty())).is_err());
}

#[test]
fn keyfile_inside_the_source_is_refused() {
    let tmp = TempDir::new().unwrap();
    let dir = sample_dir(tmp.path());
    let (inside, outside) = (dir.join("a.txt"), tmp.path().join("cle"));
    fs::write(&outside, b"cle").unwrap();
    for (keyfile, accepted) in [(outside, true), (inside, false)] {
        let enc = tmp.path().join(format!("{accepted}.crypt"));
        let cfg = EncryptConfig {
            keyfiles: vec![keyfile],
            deniable: true,
            ..config(Flags::KEYFILE)
        };
        encrypt_dir(&dir, &enc, &cfg, None).unwrap();
        assert_eq!(verify_encrypted(&dir, &enc, &cfg).is_ok(), accepted);
    }
}

/// Un fichier remplacé par un piège juste après sa création est refusé, mais un
/// chiffrement volontairement coûteux reste vérifiable.
#[test]
fn heavy_kdf_is_refused_unless_encryption_asked_for_it() {
    let tmp = TempDir::new().unwrap();
    let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&source, b"secret").unwrap();
    let mut heavy = config(Flags::empty());
    heavy.kdf_params.memory_kib = KdfParams::paranoid().memory_kib + 8;
    encrypt(&source, &enc, &heavy, None).unwrap();

    verify_encrypted(&source, &enc, &heavy).unwrap();
    let error = verify_encrypted(&source, &enc, &config(Flags::empty())).unwrap_err();
    assert!(
        format!("{error:#}").contains("réglages choisis"),
        "{error:#}"
    );
}

/// Le fichier chiffré a pu être remplacé juste avant la vérification.
#[test]
fn replaced_output_that_costs_too_much_is_refused() {
    let tmp = TempDir::new().unwrap();
    let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&source, b"secret").unwrap();
    let config = config(Flags::empty());
    encrypt(&source, &enc, &config, None).unwrap();
    verify_encrypted(&source, &enc, &config).unwrap();

    let bytes = fs::read(&enc).unwrap();
    let mut header = Header::read_from(&mut &bytes[..]).unwrap();
    let body = header.encoded_size();
    header.argon2_mem_kib = KdfParams::paranoid().memory_kib + 8;
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[body..]);
    fs::write(&enc, forged).unwrap();

    let error = verify_encrypted(&source, &enc, &config).unwrap_err();
    assert!(
        format!("{error:#}").contains("réglages choisis"),
        "{error:#}"
    );
}
