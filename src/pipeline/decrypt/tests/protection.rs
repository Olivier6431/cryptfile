//! Protection des fichiers existants, mot de passe vide, enveloppe et keyfiles.

use super::*;
use crate::crypto::envelope::{self, NONCE_LEN, SALT_LEN};
use crate::pipeline::encrypt::encrypt_dir;

fn count(dir: &Path) -> usize {
    fs::read_dir(dir).unwrap().count()
}

#[test]
fn same_input_and_output_is_refused_even_with_overwrite() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("a.txt");
    fs::write(&file, b"important").unwrap();
    for overwrite in [false, true] {
        let cfg = EncryptConfig {
            overwrite,
            ..enc_cfg(Flags::empty())
        };
        assert!(encrypt(&file, &file, &cfg, None).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"important");
    }
}

#[test]
fn existing_output_is_kept_unless_overwrite() {
    for flags in [Flags::empty(), Flags::COMPRESSED] {
        let tmp = TempDir::new().unwrap();
        let (input, enc, dec) = (
            tmp.path().join("a"),
            tmp.path().join("a.crypt"),
            tmp.path().join("out"),
        );
        fs::write(&input, b"nouveau").unwrap();
        fs::write(&enc, b"ancien chiffre").unwrap();
        fs::write(&dec, b"ancien clair").unwrap();

        assert!(encrypt(&input, &enc, &enc_cfg(flags), None).is_err());
        assert_eq!(fs::read(&enc).unwrap(), b"ancien chiffre");
        let cfg = EncryptConfig {
            overwrite: true,
            ..enc_cfg(flags)
        };
        encrypt(&input, &enc, &cfg, None).unwrap();

        assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());
        assert_eq!(fs::read(&dec).unwrap(), b"ancien clair");
        let cfg = DecryptConfig {
            overwrite: true,
            ..dec_cfg()
        };
        decrypt(&enc, &dec, &cfg, None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), b"nouveau");
        assert_eq!(count(tmp.path()), 3); // Aucun temporaire oublié.
    }
}

#[test]
fn failed_overwrite_keeps_previous_file() {
    let tmp = TempDir::new().unwrap();
    let (input, enc, dec) = (
        tmp.path().join("a"),
        tmp.path().join("a.crypt"),
        tmp.path().join("out"),
    );
    fs::write(&input, b"secret").unwrap();
    fs::write(&dec, b"ancien clair").unwrap();
    encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();
    let mut bytes = fs::read(&enc).unwrap();
    *bytes.last_mut().unwrap() ^= 0xFF; // Tag global faux : échec tardif.
    fs::write(&enc, bytes).unwrap();

    let cfg = DecryptConfig {
        overwrite: true,
        ..dec_cfg()
    };
    assert!(decrypt(&enc, &dec, &cfg, None).is_err());
    assert_eq!(fs::read(&dec).unwrap(), b"ancien clair");
    assert_eq!(count(tmp.path()), 3);
}

#[test]
fn directory_outputs_are_protected() {
    let tmp = TempDir::new().unwrap();
    let src = make_sample_dir(tmp.path());
    let enc = tmp.path().join("d.crypt");
    fs::write(&enc, b"ancien").unwrap();
    let err = encrypt_dir(&src, &enc, &enc_cfg(Flags::empty()), None).unwrap_err();
    assert!(err.to_string().contains("existe déjà"));
    assert_eq!(fs::read(&enc).unwrap(), b"ancien");

    fs::remove_file(&enc).unwrap();
    encrypt_dir(&src, &enc, &enc_cfg(Flags::empty()), None).unwrap();
    // Dossier non vide refusé, dossier vide accepté.
    assert!(decrypt(&enc, &src, &dec_cfg(), None).is_err());
    let empty = tmp.path().join("vide");
    fs::create_dir(&empty).unwrap();
    decrypt(&enc, &empty, &dec_cfg(), None).unwrap();
    assert_eq!(fs::read(empty.join("a.txt")).unwrap(), b"fichier A");
}

#[test]
fn empty_password_is_refused() {
    let tmp = TempDir::new().unwrap();
    let input = tmp.path().join("a");
    fs::write(&input, b"x").unwrap();
    let cfg = EncryptConfig {
        password: Zeroizing::new(vec![]),
        ..enc_cfg(Flags::empty())
    };
    assert!(encrypt(&input, &tmp.path().join("b"), &cfg, None).is_err());
    assert_eq!(count(tmp.path()), 1);
}

#[test]
fn deniable_envelope_requires_the_keyfiles() {
    let tmp = TempDir::new().unwrap();
    let (input, enc, dec) = (
        tmp.path().join("a"),
        tmp.path().join("e"),
        tmp.path().join("d"),
    );
    let keyfiles = vec![tmp.path().join("k2"), tmp.path().join("k1")];
    fs::write(&input, b"secret").unwrap();
    fs::write(&keyfiles[0], b"cle 2").unwrap();
    fs::write(&keyfiles[1], b"cle 1").unwrap();

    for (flags, ordered) in [
        (Flags::KEYFILE, false),
        (Flags::KEYFILE | Flags::KEYFILE_ORDERED, true),
    ] {
        let cfg = EncryptConfig {
            keyfiles: keyfiles.clone(),
            keyfile_ordered: ordered,
            deniable: true,
            overwrite: true,
            ..enc_cfg(flags)
        };
        encrypt(&input, &enc, &cfg, None).unwrap();

        // Le mot de passe seul ne doit donner aucun indice sur l'enveloppe.
        let bytes = fs::read(&enc).unwrap();
        let (head, body) = bytes.split_at(envelope::OVERHEAD);
        let salt: [u8; SALT_LEN] = head[..SALT_LEN].try_into().unwrap();
        let nonce: [u8; NONCE_LEN] = head[SALT_LEN..].try_into().unwrap();
        let found = envelope::open(PASSWORD, &salt, &nonce, &[None], &body[..136], |b| {
            b.starts_with(&MAGIC)
        });
        assert!(found.unwrap().is_none());
        assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());

        let cfg = DecryptConfig {
            keyfiles: keyfiles.clone(),
            overwrite: true,
            ..dec_cfg()
        };
        decrypt(&enc, &dec, &cfg, None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), b"secret");
        fs::remove_file(&dec).unwrap();
    }
}

/// Un fichier piégé ne doit pas pouvoir épuiser la mémoire.
#[test]
fn heavy_kdf_needs_an_explicit_choice() {
    let tmp = TempDir::new().unwrap();
    let (input, enc, dec) = (
        tmp.path().join("plain"),
        tmp.path().join("enc"),
        tmp.path().join("dec"),
    );
    fs::write(&input, b"secret").unwrap();
    let mut config = enc_cfg(Flags::empty());
    config.kdf_params = KdfParams {
        memory_kib: KdfParams::paranoid().memory_kib + 8,
        iterations: 1,
        parallelism: 1,
    };
    encrypt(&input, &enc, &config, None).unwrap();

    let error = decrypt(&enc, &dec, &dec_cfg(), None).unwrap_err();
    assert!(error.is::<crate::crypto::cost::HeavyFile>(), "{error:#}");
    assert!(ensure_usual_cost(&enc).is_err());
    assert!(ensure_usual_cost(&input).is_ok());
    assert!(!dec.exists());

    // Les fichiers de l'ancienne ligne de commande restent lisibles.
    let config = DecryptConfig {
        cost: CostPolicy::Accepted(ensure_usual_cost(&enc).unwrap_err()),
        ..dec_cfg()
    };
    decrypt(&enc, &dec, &config, None).unwrap();
    assert_eq!(fs::read(&dec).unwrap(), b"secret");
}

#[test]
fn deniable_refuses_inner_kdf_stronger_than_envelope() {
    assert!(envelope::ensure_covers(&KdfParams::paranoid()).is_ok());
    let mut stronger = KdfParams::paranoid();
    stronger.iterations += 1;
    assert!(envelope::ensure_covers(&stronger).is_err());
}
