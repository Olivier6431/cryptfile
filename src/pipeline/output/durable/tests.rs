use super::*;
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
