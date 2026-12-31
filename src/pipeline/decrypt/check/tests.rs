use super::*;
use std::fs;
use std::path::PathBuf;

use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::crypto::cost::HeavyFile;
use crate::crypto::kdf::KdfParams;
use crate::format::header::Header;
use crate::pipeline::encrypt::{EncryptConfig, encrypt, encrypt_dir, encrypt_stream};
use crate::pipeline::{decrypt, limits::RestoreLimits};
use crate::util::Cancel;

fn enc_cfg(flags: Flags) -> EncryptConfig {
    EncryptConfig {
        password: Zeroizing::new(b"secret".to_vec()),
        flags,
        kdf_params: KdfParams {
            memory_kib: 64,
            iterations: 2,
            parallelism: 1,
        },
        ..Default::default()
    }
}

fn dec_cfg() -> DecryptConfig {
    DecryptConfig {
        password: Zeroizing::new(b"secret".to_vec()),
        ..Default::default()
    }
}

/// Un dossier de deux fichiers, et ce qui en est chiffré avec `flags`.
struct Sample {
    tmp: TempDir,
    enc: PathBuf,
}

impl Sample {
    /// `whole` : tout le dossier, sinon un seul fichier de plusieurs blocs.
    fn new(flags: Flags, whole: bool) -> Self {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("d");
        fs::create_dir(&dir).unwrap();
        let data: Vec<u8> = (0..2_500_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(dir.join("a"), data).unwrap();
        fs::write(dir.join("b"), b"b").unwrap();
        let enc = tmp.path().join("e.crypt");
        if whole {
            encrypt_dir(&dir, &enc, &enc_cfg(flags), None).unwrap();
        } else {
            encrypt(&dir.join("a"), &enc, &enc_cfg(flags), None).unwrap();
        }
        Self { tmp, enc }
    }

    /// Chiffre `content` tel quel, en annonçant `flags`.
    fn forged(content: &[u8], flags: Flags) -> Self {
        let tmp = TempDir::new().unwrap();
        let enc = tmp.path().join("e.crypt");
        encrypt_stream(&mut &content[..], &enc, &enc_cfg(flags), None).unwrap();
        Self { tmp, enc }
    }

    fn header_len(&self) -> usize {
        let bytes = fs::read(&self.enc).unwrap();
        Header::read_from(&mut &bytes[..]).unwrap().encoded_size()
    }

    fn damage(&self, offset: usize) {
        let mut bytes = fs::read(&self.enc).unwrap();
        bytes[offset] ^= 0xFF;
        fs::write(&self.enc, bytes).unwrap();
    }

    /// Vérifie, et contrôle que rien n'a été écrit ni modifié à côté.
    fn check(&self) -> Result<Integrity> {
        let state = || {
            let files = walkdir::WalkDir::new(self.tmp.path()).sort_by_file_name();
            let files = files.into_iter().map(|e| e.unwrap().into_path());
            files.map(|p| (fs::read(&p).ok(), p)).collect::<Vec<_>>()
        };
        let before = state();
        let result = check_integrity(&self.enc, &dec_cfg(), None);
        assert!(state() == before);
        result
    }

    /// Résultat du vrai déchiffrement : le verdict doit toujours être le même.
    fn decrypt(&self) -> Result<usize> {
        decrypt(&self.enc, &self.tmp.path().join("sortie"), &dec_cfg(), None)
    }
}

#[test]
fn intact_files_are_recognised_with_every_option() {
    let all = Flags::COMPRESSED | Flags::REED_SOLOMON | Flags::PARANOID | Flags::PADDED;
    for flags in [Flags::empty(), Flags::COMPRESSED, Flags::PADDED, all] {
        for whole in [false, true] {
            let sample = Sample::new(flags, whole);
            assert_eq!(sample.check().unwrap(), Integrity::Intact, "{flags:?}");
            assert_eq!(sample.decrypt().unwrap(), 0);
        }
    }
    // Un fichier vide aussi.
    let empty = Sample::forged(b"", Flags::empty());
    assert_eq!(empty.check().unwrap(), Integrity::Intact);
}

#[test]
fn small_damage_is_repairable_and_left_as_it_is() {
    // L'en-tête, toujours réparable.
    let sample = Sample::new(Flags::empty(), false);
    sample.damage(40);
    let found = sample.check().unwrap();
    assert_eq!(found, Integrity::Repairable { blocks: 1 });
    assert_eq!(sample.decrypt().unwrap(), 1);

    // Le contenu, avec Reed-Solomon.
    for whole in [false, true] {
        let sample = Sample::new(Flags::REED_SOLOMON, whole);
        sample.damage(40);
        sample.damage(sample.header_len() + 500);
        sample.damage(sample.header_len() + 1_500_000);
        let blocks = sample.decrypt().unwrap();
        assert_eq!(blocks, 3);
        assert_eq!(sample.check().unwrap(), Integrity::Repairable { blocks });
    }
}

#[test]
fn damaged_files_are_unreadable() {
    let refused = |sample: &Sample| {
        let error = sample.check().unwrap_err();
        assert!(error.is::<Unreadable>(), "{error:#}");
        sample.decrypt().unwrap_err();
    };
    // Le contenu, au début comme dans le dernier bloc, et le tag final.
    let sample = Sample::new(Flags::empty(), false);
    let len = fs::read(&sample.enc).unwrap().len();
    for offset in [sample.header_len() + 500, len - 100, len - 1] {
        sample.damage(offset);
        refused(&sample);
        sample.damage(offset);
    }
    assert_eq!(sample.check().unwrap(), Integrity::Intact);

    // Trop d'octets abîmés dans le même bloc, puis dans l'en-tête.
    let sample = Sample::new(Flags::REED_SOLOMON, false);
    let start = sample.header_len() + 500;
    (0..20).for_each(|i| sample.damage(start + i));
    refused(&sample);
    let sample = Sample::new(Flags::empty(), false);
    (40..60).for_each(|i| sample.damage(i));
    refused(&sample);

    // Un fichier coupé.
    let sample = Sample::new(Flags::empty(), false);
    let bytes = fs::read(&sample.enc).unwrap();
    for len in [sample.header_len() + 10, bytes.len() - 1] {
        fs::write(&sample.enc, &bytes[..len]).unwrap();
        refused(&sample);
    }
}

/// Authentique, mais impossible à restituer : le MAC seul ne suffit pas.
#[test]
fn content_that_cannot_be_restored_is_unreadable() {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(5000);
    header.set_cksum();
    tar.append_data(&mut header, "a", &[7u8; 5000][..]).unwrap();
    let tar = tar.into_inner().unwrap();
    let archive = Sample::forged(&tar, Flags::ARCHIVE);
    assert_eq!(archive.check().unwrap(), Integrity::Intact);

    for (content, flags) in [
        (&[1u8; 2000][..], Flags::ARCHIVE),
        (&tar[..3000], Flags::ARCHIVE),
    ] {
        let sample = Sample::forged(content, flags);
        let error = sample.check().unwrap_err();
        assert!(error.is::<Unreadable>(), "{error:#}");
        sample.decrypt().unwrap_err();
    }

    // Le chiffrement compresse lui-même : le gzip abîmé est donné directement.
    let mut gzip = Vec::new();
    let mut encoder = flate2::read::GzEncoder::new(&tar[..], flate2::Compression::fast());
    encoder.read_to_end(&mut gzip).unwrap();
    for flags in [Flags::COMPRESSED, Flags::COMPRESSED | Flags::ARCHIVE] {
        read_content(&gzip[..], flags).unwrap();
        read_content(&gzip[..gzip.len() - 1], flags).unwrap_err();
        read_content(&b"pas un gzip"[..], flags).unwrap_err();
    }
}

#[test]
fn other_failures_say_nothing_about_the_file() {
    let sample = Sample::new(Flags::empty(), false);
    let fails = |config: &DecryptConfig, path: &Path| {
        let error = check_integrity(path, config, None).unwrap_err();
        assert!(!error.is::<Unreadable>(), "{error:#}");
        error
    };
    let wrong = DecryptConfig {
        password: Zeroizing::new(b"autre".to_vec()),
        ..Default::default()
    };
    assert!(
        fails(&wrong, &sample.enc)
            .to_string()
            .contains("Mot de passe")
    );
    fails(&dec_cfg(), &sample.tmp.path().join("absent"));
    fails(&dec_cfg(), &sample.tmp.path().join("d").join("b"));

    let cancel = Cancel::default();
    cancel.request();
    let cancelled = DecryptConfig {
        cancel,
        ..dec_cfg()
    };
    assert!(is_cancelled(&fails(&cancelled, &sample.enc)));

    // Une panne du disque, même cachée par une autre erreur.
    let disk = || io::Error::from_raw_os_error(5);
    for error in [
        anyhow::Error::new(disk()).context("Lecture"),
        io::Error::other(anyhow::Error::new(disk()).context("Lecture")).into(),
    ] {
        assert!(!unreadable(error).is::<Unreadable>());
    }
    assert!(unreadable(io::Error::from(io::ErrorKind::UnexpectedEof).into()).is::<Unreadable>());
}

#[test]
fn costly_file_is_refused_before_any_calculation() {
    let sample = Sample::new(Flags::empty(), false);
    let bytes = fs::read(&sample.enc).unwrap();
    let mut header = Header::read_from(&mut &bytes[..]).unwrap();
    header.argon2_mem_kib = 2 * 1024 * 1024;
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[sample.header_len()..]);
    fs::write(&sample.enc, forged).unwrap();
    let error = sample.check().unwrap_err();
    assert!(error.is::<HeavyFile>() && !error.is::<Unreadable>());
}

/// Le disque n'est pas sollicité : ses limites d'écriture ne comptent pas.
#[test]
fn a_full_disk_does_not_prevent_the_check() {
    let sample = Sample::new(Flags::COMPRESSED, true);
    let config = DecryptConfig {
        limits: RestoreLimits {
            max_bytes: Some(0),
            min_free: Some(u64::MAX),
        },
        ..dec_cfg()
    };
    let found = check_integrity(&sample.enc, &config, None).unwrap();
    assert_eq!(found, Integrity::Intact);
}

#[test]
fn progress_reaches_the_end() {
    let sample = Sample::new(Flags::empty(), false);
    let pb = ProgressBar::hidden();
    let len = fs::metadata(&sample.enc).unwrap().len();
    pb.set_length(len);
    check_integrity(&sample.enc, &dec_cfg(), Some(&pb)).unwrap();
    assert!(pb.position() > len * 9 / 10 && pb.position() <= len);
}
