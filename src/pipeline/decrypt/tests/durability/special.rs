//! Droits particuliers, dossier déjà présent et fichier abîmé.

use super::*;
use crate::pipeline::encrypt::encrypt_stream;

/// Chiffre une archive d'un fichier `a`, dont les droits sont choisis.
fn archive_with_mode(tmp: &TempDir, mode: u32) -> PathBuf {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_mode(mode);
    header.set_size(7);
    let content: &[u8] = b"contenu";
    builder.append_data(&mut header, "a", content).unwrap();
    let archive = builder.into_inner().unwrap();
    let enc = tmp.path().join("enc");
    encrypt_stream(&mut &archive[..], &enc, &enc_cfg(Flags::ARCHIVE), None).unwrap();
    enc
}

#[test]
fn protected_files_are_synchronised_and_stay_protected() {
    // Lecture seule, puis illisible pour son propriétaire (Unix).
    for mode in [0o444, 0o200, 0o000] {
        let tmp = TempDir::new().unwrap();
        let enc = archive_with_mode(&tmp, mode);
        let out = tmp.path().join("out");
        let _armed = faults::arm(&[]);
        decrypt(&enc, &out, &dec_cfg(), None).unwrap();
        let synced = faults::log()
            .iter()
            .filter(|(p, _)| *p == Point::File)
            .count();
        assert_eq!(synced, 1);
        let permissions = fs::metadata(out.join("a")).unwrap().permissions();
        assert_eq!(permissions.readonly(), mode & 0o200 == 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(permissions.mode() & 0o777, mode);
        }
        #[cfg(windows)]
        assert_eq!(fs::read(out.join("a")).unwrap(), b"contenu");
    }
}

#[test]
fn existing_folder_is_synchronised_too() {
    let sample = Sample::new(&NESTED);
    fs::create_dir(&sample.out).unwrap();
    let config = DecryptConfig {
        overwrite: true,
        ..dec_cfg()
    };
    let run = |faults| {
        let _armed = faults::arm(faults);
        decrypt(&sample.enc, &sample.out, &config, None)
    };
    let error = run(&[(Point::File, 0, ErrorKind::Other)]).unwrap_err();
    assert!(format!("{error:#}").contains("Extraction incomplète"));
    let error = run(&[(Point::Folder, 0, ErrorKind::Unsupported)]).unwrap_err();
    assert!(error.is::<PublicationError>());
    assert!(!format!("{error:#}").contains("incomplète"));
    run(&[]).unwrap();
    sample.assert_complete(&sample.out);
    sample.assert_crypt_is_kept();
}

/// L'avertissement « fichier abîmé » n'est pas perdu avec le résultat.
#[test]
fn repaired_file_is_still_reported_after_a_failure() {
    let sample = Sample::new(&["a"]);
    let mut bytes = sample.bytes.clone();
    bytes[20] ^= 1; // Dans l'en-tête, toujours réparable.
    fs::write(&sample.enc, &bytes).unwrap();
    let _armed = faults::arm(&[(Point::Parent, 0, ErrorKind::Other)]);
    let error = sample.decrypt(false).unwrap_err();
    assert!(error.is::<PublicationError>());
    assert!(format!("{error:#}").contains("1 bloc(s)"), "{error:#}");
}
