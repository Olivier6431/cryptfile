use super::*;
use std::io::ErrorKind;
use tempfile::TempDir;

#[test]
fn missing_element_is_an_error() {
    let tmp = TempDir::new().unwrap();
    let absent = tmp.path().join("absent");
    assert!(sync_dir(&absent).is_err());
    assert!(sync_parent(&absent.join("a")).is_err());
    assert!(sync_contents(&absent, &Cancel::default()).is_err());
    sync_dir(tmp.path()).unwrap();
    sync_parent(&absent).unwrap();
    assert!(
        sync_contents(tmp.path(), &Cancel::default())
            .unwrap()
            .is_none()
    );
}

#[test]
fn only_a_refusal_to_synchronise_a_folder_is_tolerated() {
    use io::ErrorKind::{InvalidInput, NotFound, Other, PermissionDenied, Unsupported};
    for kind in [Unsupported, InvalidInput, PermissionDenied] {
        assert_eq!(unless_serious(kind.into()).unwrap().kind(), kind);
    }
    // Pour un fichier, un accès refusé reste une erreur.
    assert!(!is_unsupported(&PermissionDenied.into()));
    for kind in [Other, NotFound, io::ErrorKind::StorageFull] {
        assert_eq!(unless_serious(kind.into()).unwrap_err().kind(), kind);
    }
}

/// Un dossier illisible donne un doute, même s'il cache d'autres fichiers.
#[cfg(unix)]
#[test]
fn unreadable_folder_leaves_a_doubt() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let hidden = tmp.path().join("d");
    fs::create_dir(&hidden).unwrap();
    fs::write(hidden.join("a"), b"a").unwrap();
    let set = |mode| fs::set_permissions(&hidden, fs::Permissions::from_mode(mode)).unwrap();
    set(0o300);
    let doubt = sync_contents(tmp.path(), &Cancel::default()).unwrap();
    set(0o700);
    assert_eq!(doubt.unwrap().kind(), io::ErrorKind::PermissionDenied);
}

/// Un lien n'est pas suivi : sa cible n'appartient pas à la sortie.
#[cfg(unix)]
#[test]
fn links_are_not_followed() {
    let tmp = TempDir::new().unwrap();
    std::os::unix::fs::symlink("/absent", tmp.path().join("lien")).unwrap();
    let _armed = faults::arm(&[(Point::File, 0, io::ErrorKind::Other)]);
    let doubt = sync_contents(tmp.path(), &Cancel::default()).unwrap();
    assert!(doubt.is_none());
}

/// Vrais codes des systèmes, et non leur traduction par la bibliothèque standard.
#[test]
fn system_codes_are_told_apart() {
    // Fonction invalide, non géré, paramètre invalide ; puis E/S, CRC, disque plein.
    #[cfg(windows)]
    let (unsupported, serious) = ([1, 50, 87], [1117, 23, 112]);
    // ENOTTY, EINVAL, EOPNOTSUPP ; puis EIO, ENOSPC, EROFS.
    #[cfg(target_os = "linux")]
    let (unsupported, serious) = ([25, 22, 95], [5, 28, 30]);
    #[cfg(any(windows, target_os = "linux"))]
    {
        for code in unsupported {
            assert!(
                is_unsupported(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        for code in serious {
            assert!(
                !is_unsupported(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
    }
}

/// Droits exacts d'un fichier, tels que le système les décrit.
fn rights(path: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        format!("{:o}", fs::metadata(path).unwrap().permissions().mode())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let output = std::process::Command::new("icacls").arg(path).output();
        let acl = String::from_utf8_lossy(&output.unwrap().stdout).into_owned();
        format!("{:x} {acl}", fs::metadata(path).unwrap().file_attributes())
    }
}

/// Crée un fichier que [`open_file`] ne peut pas ouvrir, avec des droits particuliers.
fn protected(dir: &Path) -> PathBuf {
    let path = dir.join("a");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&path, b"a").unwrap();
        // Des droits pour le groupe et les autres, aucun pour le propriétaire.
        fs::set_permissions(&path, Permissions::from_mode(0o2043)).unwrap();
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const READONLY_HIDDEN_SYSTEM: u32 = 1 | 2 | 4;
        fs::write(&path, b"a").unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-5-32-546:(R)"]) // Invités, absents par défaut.
            .output()
            .unwrap();
        assert!(grant.status.success());
        let with_attributes = dir.join("b");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .attributes(READONLY_HIDDEN_SYSTEM)
            .open(&with_attributes)
            .unwrap();
        fs::set_permissions(&path, fs::metadata(&with_attributes).unwrap().permissions()).unwrap();
        fs::set_permissions(&with_attributes, {
            let mut permissions = fs::metadata(&with_attributes).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            permissions
        })
        .unwrap();
        fs::remove_file(with_attributes).unwrap();
    }
    path
}

#[test]
fn rights_are_restored_exactly_even_after_an_error() {
    let tmp = TempDir::new().unwrap();
    let path = protected(tmp.path());
    let before = rights(&path);
    let permissions = || fs::metadata(&path).unwrap().permissions();
    assert!(!can_open(&permissions()));

    let _armed = faults::arm(&[(Point::File, 0, ErrorKind::Other)]);
    assert!(sync_file(&path, permissions()).is_err());
    assert_eq!(rights(&path), before);
    // La panne est passée : ce second essai réussit.
    sync_file(&path, permissions()).unwrap();
    assert_eq!(rights(&path), before);
}

/// Un autre programme garde le fichier : il est impossible de l'ouvrir.
#[cfg(windows)]
#[test]
fn rights_are_restored_if_the_file_cannot_be_opened() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    let tmp = TempDir::new().unwrap();
    let path = protected(tmp.path());
    let before = rights(&path);
    let mut options = OpenOptions::new();
    let lock = options.read(true).share_mode(FILE_SHARE_READ).open(&path);
    let permissions = fs::metadata(&path).unwrap().permissions();
    assert!(sync_file(&path, permissions).is_err());
    drop(lock.unwrap());
    assert_eq!(rights(&path), before);
}

/// Seule la lecture par le propriétaire est ajoutée, et jamais l'écriture.
#[cfg(unix)]
#[test]
fn only_the_missing_right_is_added() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("a");
    fs::write(&path, b"a").unwrap();
    for mode in [0o000, 0o200, 0o040, 0o007] {
        allow_access(&path, Permissions::from_mode(mode)).unwrap();
        let given = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(given, mode | 0o400);
    }
}
