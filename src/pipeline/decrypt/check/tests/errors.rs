//! Échecs qui ne prouvent rien sur l'état du fichier, et textes des messages.

use super::*;
use crate::crypto::cost::HeavyFile;
use crate::util::Cancel;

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

    // Une panne du système, même cachée par une autre erreur.
    let disk = || io::Error::from_raw_os_error(5);
    let kind = |kind: io::ErrorKind| anyhow::Error::new(io::Error::from(kind));
    for error in [
        kind(io::ErrorKind::OutOfMemory),
        kind(io::ErrorKind::PermissionDenied),
        kind(io::ErrorKind::TimedOut).context("Lecture"),
        anyhow::Error::new(Changed).context("Lecture"),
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

/// Un fichier d'une version plus récente n'est pas abîmé.
#[test]
fn unknown_format_is_not_called_damaged() {
    // Version, option inconnue, puis version avec une longueur sans signification ici.
    for edits in [&[(9, 3)][..], &[(14, 0x80)], &[(9, 3), (17, 0xFF)]] {
        let sample = Sample::new(Flags::empty(), false);
        let mut bytes = fs::read(&sample.enc).unwrap();
        let len = sample.header_len();
        let mut raw = crate::format::ecc::decode_slice(&bytes[..len])
            .unwrap()
            .data;
        edits.iter().for_each(|&(at, value)| raw[at] = value);
        let encoded = crate::format::ecc::encode_slice(&raw);
        bytes[..len].copy_from_slice(&encoded);
        fs::write(&sample.enc, bytes).unwrap();

        let error = sample.check().unwrap_err();
        assert!(error.is::<UnsupportedFormat>(), "{edits:?} : {error:#}");
        assert!(!error.is::<Unreadable>());
    }
}

/// Un autre programme l'écrit encore : ni « intact », ni « illisible ».
#[test]
fn a_file_changed_during_the_check_has_no_verdict() {
    let sample = Sample::new(Flags::empty(), false);
    let bytes = fs::read(&sample.enc).unwrap();
    let verdict = |modify: &dyn Fn()| {
        fs::write(&sample.enc, &bytes).unwrap();
        unless_changed(&sample.enc, || {
            let result = check_once(&sample.enc, &dec_cfg(), None);
            modify();
            result
        })
    };
    assert_eq!(verdict(&|| ()).unwrap(), Integrity::Intact);

    // Modifié après une lecture réussie, puis avant une lecture qui échoue.
    let error = verdict(&|| fs::write(&sample.enc, &bytes[1..]).unwrap()).unwrap_err();
    assert!(error.is::<Changed>(), "{error:#}");
    fs::write(&sample.enc, &bytes).unwrap();
    let error = unless_changed(&sample.enc, || {
        fs::write(&sample.enc, &bytes[..5000]).unwrap();
        check_once(&sample.enc, &dec_cfg(), None)
    })
    .unwrap_err();
    assert!(error.is::<Changed>() && !error.is::<Unreadable>());

    // Même taille, mais une autre date.
    let error = verdict(&|| {
        let file = fs::OpenOptions::new().write(true).open(&sample.enc);
        file.unwrap().set_modified(SystemTime::UNIX_EPOCH).unwrap();
    })
    .unwrap_err();
    assert!(error.is::<Changed>());

    // Disparu : impossible de conclure non plus.
    let error = verdict(&|| fs::remove_file(&sample.enc).unwrap()).unwrap_err();
    assert!(!error.is::<Unreadable>());
}

/// Un nom de fichier ou un morceau de contenu ne doit pas passer dans un message.
#[test]
fn messages_never_quote_the_content() {
    let mut header = tar::Header::new_gnu();
    header.set_path("nom-secret").unwrap();
    header.set_size(3);
    header.set_cksum();
    for (at, text) in [(148, &b"SECRET!!"[..]), (124, b"SECRET-TAIL!")] {
        let mut bytes = header.as_bytes().to_vec();
        bytes[at..at + text.len()].copy_from_slice(text);
        if at == 124 {
            let mut forged = tar::Header::new_gnu();
            forged.as_mut_bytes().copy_from_slice(&bytes);
            forged.set_cksum();
            bytes = forged.as_bytes().to_vec();
        }
        let sample = Sample::forged(&bytes, Flags::ARCHIVE);
        let error = sample.check().unwrap_err();
        let shown = format!("{error:#} {error:?}").to_lowercase();
        assert!(error.is::<Unreadable>());
        assert!(!shown.contains("secret"), "{shown}");
    }
}
