//! Les quatre états possibles après une publication.

use super::*;
use crate::pipeline::encrypt::encrypt;

fn uncertain(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref(),
        Some(PublicationError::Uncertain { .. })
    )
}

fn unknown(error: &anyhow::Error) -> bool {
    matches!(error.downcast_ref(), Some(PublicationError::Unknown { .. }))
}

/// Éléments temporaires restés à côté de la sortie.
fn leftovers(root: &Path) -> Vec<PathBuf> {
    let paths = fs::read_dir(root).unwrap().map(|e| e.unwrap().path());
    paths
        .filter(|p| p.extension().is_some_and(|e| e == "tmp"))
        .collect()
}

#[test]
fn refused_publication_leaves_nothing() {
    let sample = Sample::new(&NESTED);
    for delete in [false, true] {
        let _armed = faults::arm(&[(Point::Publish, 0, ErrorKind::Other)]);
        let error = sample.decrypt(delete).unwrap_err();
        assert!(!error.is::<PublicationError>(), "{error:#}");
        sample.assert_not_published();
    }
    // Un dossier vide qui était déjà là n'est pas retiré.
    fs::create_dir(&sample.out).unwrap();
    let _armed = faults::arm(&[(Point::Publish, 0, ErrorKind::Other)]);
    sample.decrypt(false).unwrap_err();
    assert!(sample.out.is_dir() && leftovers(sample.tmp.path()).is_empty());
}

#[test]
fn folder_published_without_certainty_is_kept_and_reported() {
    for fault in [
        (Point::PublishAnswer, 0, ErrorKind::Other),
        (Point::Parent, 0, ErrorKind::Other),
        (Point::Parent, 0, ErrorKind::Unsupported),
        // Système de fichiers qui ne sait pas synchroniser un dossier.
        (Point::Folder, 0, ErrorKind::Unsupported),
        (Point::Folder, 3, ErrorKind::InvalidInput),
        (Point::Folder, 5, ErrorKind::PermissionDenied),
    ] {
        for delete in [false, true] {
            let sample = Sample::new(&NESTED);
            let _armed = faults::arm(&[fault]);
            let error = sample.decrypt(delete).unwrap_err();
            assert!(uncertain(&error), "{fault:?} : {error:#}");
            let text = format!("{error:#}");
            assert!(text.contains("est complet") && text.contains("gardé"));
            sample.assert_complete(&sample.out);
            sample.assert_crypt_is_kept();
            assert!(leftovers(sample.tmp.path()).is_empty());
        }
    }
}

#[test]
fn unknown_state_deletes_nothing() {
    for (answer, published) in [(Point::PublishAnswer, true), (Point::Publish, false)] {
        let sample = Sample::new(&NESTED);
        let _armed = faults::arm(&[
            (answer, 0, ErrorKind::Other),
            (Point::Inspect, 0, ErrorKind::Other),
        ]);
        let error = sample.decrypt(true).unwrap_err();
        assert!(unknown(&error), "{error:#}");
        sample.assert_crypt_is_kept();
        let left = leftovers(sample.tmp.path());
        assert_eq!(left.len(), usize::from(!published));
        // Le contenu est toujours là, sous l'un des deux noms cités.
        let place = left.first().unwrap_or(&sample.out);
        sample.assert_complete(place);
        let shown = place.file_name().unwrap().to_str().unwrap();
        let text = format!("{error:#}");
        assert!(text.contains(shown) && text.contains("en clair"));
    }
}

/// Un simple fichier suit les mêmes règles, au chiffrement comme au déchiffrement.
#[test]
fn single_files_follow_the_same_rules() {
    let tmp = TempDir::new().unwrap();
    let [plain, enc, new_enc, out] = ["plain", "enc", "new", "out"].map(|n| tmp.path().join(n));
    fs::write(&plain, b"contenu").unwrap();
    encrypt(&plain, &enc, &enc_cfg(Flags::empty()), None).unwrap();
    let run = |encrypting: bool, overwrite: bool| {
        if encrypting {
            let config = EncryptConfig {
                overwrite,
                ..enc_cfg(Flags::empty())
            };
            encrypt(&plain, &new_enc, &config, None)
        } else {
            let config = DecryptConfig {
                overwrite,
                ..dec_cfg()
            };
            decrypt(&enc, &out, &config, None).map(|_| ())
        }
    };
    let other = ErrorKind::Other;
    for encrypting in [false, true] {
        let output = if encrypting { &new_enc } else { &out };
        for overwrite in [false, true] {
            for point in [Point::PublishAnswer, Point::Parent] {
                let _armed = faults::arm(&[(point, 0, other)]);
                assert!(uncertain(&run(encrypting, overwrite).unwrap_err()));
                assert!(encrypting || fs::read(output).unwrap() == b"contenu");
                fs::remove_file(output).unwrap();
            }
            let _armed =
                faults::arm(&[(Point::PublishAnswer, 0, other), (Point::Inspect, 0, other)]);
            let error = run(encrypting, overwrite).unwrap_err();
            assert!(unknown(&error));
            // Un reste chiffré n'est pas annoncé comme étant en clair.
            assert_eq!(format!("{error:#}").contains("en clair"), !encrypting);
            assert!(encrypting || fs::read(output).unwrap() == b"contenu");
            fs::remove_file(output).unwrap();
        }
        // Avec remplacement, l'ancien fichier reste intact.
        fs::write(output, b"ancien").unwrap();
        let _armed = faults::arm(&[(Point::Publish, 0, other)]);
        let error = run(encrypting, true).unwrap_err();
        assert!(!error.is::<PublicationError>(), "{error:#}");
        assert_eq!(fs::read(output).unwrap(), b"ancien");
        fs::remove_file(output).unwrap();
        assert!(leftovers(tmp.path()).is_empty());
    }
    assert!(plain.exists() && enc.exists());
}
