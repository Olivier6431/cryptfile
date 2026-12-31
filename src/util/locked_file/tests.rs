use super::*;
use tempfile::TempDir;

fn files<const N: usize>(tmp: &TempDir, names: [&str; N]) -> [PathBuf; N] {
    names.map(|name| {
        let path = tmp.path().join(name);
        fs::write(&path, name).unwrap();
        path
    })
}

#[test]
fn file_is_destroyed_through_its_handle() {
    let tmp = TempDir::new().unwrap();
    let [a] = files(&tmp, ["a"]);
    LockedFile::open(&a).unwrap().destroy(None).unwrap();
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn file_with_several_names_is_refused_and_kept() {
    let tmp = TempDir::new().unwrap();
    let [a, c] = files(&tmp, ["a", "c"]);
    let b = tmp.path().join("b");
    fs::hard_link(&a, &b).unwrap();
    let error = LockedFile::open(&b).unwrap_err();
    assert!(error.to_string().contains("plusieurs noms"), "{error:#}");

    // Second nom créé après l'ouverture, que le verrou n'empêche pas.
    let locked = LockedFile::open(&c).unwrap();
    fs::hard_link(&c, tmp.path().join("d")).unwrap();
    assert!(locked.destroy(None).is_err());
    assert_eq!(fs::read(&a).unwrap(), b"a");
    assert_eq!(fs::read(tmp.path().join("d")).unwrap(), b"c");
}

#[test]
fn missing_file_and_folder_are_refused() {
    let tmp = TempDir::new().unwrap();
    assert!(LockedFile::open(&tmp.path().join("absent")).is_err());
    assert!(LockedFile::open(tmp.path()).is_err());
}

#[test]
fn read_only_file_is_protected_again_when_kept() {
    let tmp = TempDir::new().unwrap();
    let [a] = files(&tmp, ["a"]);
    let read_only = || fs::metadata(&a).unwrap().permissions().readonly();
    let mut permissions = fs::metadata(&a).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&a, permissions).unwrap();

    let locked = LockedFile::open(&a).unwrap();
    assert!(!read_only());
    drop(locked);
    assert!(read_only());

    LockedFile::open(&a).unwrap().destroy(None).unwrap();
    assert!(!a.exists());
}

/// Le fichier vidé est supprimé par son nom : un autre fichier placé là est gardé.
#[test]
fn foreign_or_rewritten_file_survives_the_final_removal() {
    let tmp = TempDir::new().unwrap();
    let [a, b] = files(&tmp, ["a", "b"]);
    let identity = |path: &Path| identity::of_path(path).unwrap().identity;

    let error = remove_emptied(&a, identity(&b)).unwrap_err();
    assert!(error.to_string().contains("gardé ici"), "{error:#}");
    // Bonne identité, mais le fichier n'est plus vide.
    assert!(remove_emptied(&a, identity(&a)).is_err());
    assert_eq!(fs::read(&a).unwrap(), b"a");
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 2);

    fs::write(&a, b"").unwrap();
    remove_emptied(&a, identity(&a)).unwrap();
    assert!(!a.exists());
}

#[cfg(unix)]
#[test]
fn symbolic_link_is_refused_and_its_target_kept() {
    let tmp = TempDir::new().unwrap();
    let [target] = files(&tmp, ["cible"]);
    let link = tmp.path().join("lien");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(LockedFile::open(&link).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"cible");
    assert!(link.is_symlink());
}

/// Sans verrou obligatoire, le remplacement est possible, mais il est détecté.
#[cfg(unix)]
#[test]
fn replaced_file_is_detected_and_kept() {
    let tmp = TempDir::new().unwrap();
    let [a, new] = files(&tmp, ["a", "nouveau"]);
    let locked = LockedFile::open(&a).unwrap();
    fs::rename(&new, &a).unwrap();
    let error = locked.destroy(None).unwrap_err();
    assert!(error.to_string().contains("remplacé"), "{error:#}");
    assert_eq!(fs::read(&a).unwrap(), b"nouveau");
}

#[cfg(windows)]
#[test]
fn locked_file_can_only_be_read_by_others() {
    let tmp = TempDir::new().unwrap();
    let [a, b] = files(&tmp, ["a", "b"]);
    let locked = LockedFile::open(&a).unwrap();
    assert_eq!(fs::read(&a).unwrap(), b"a");
    assert!(fs::write(&a, b"autre").is_err());
    assert!(fs::remove_file(&a).is_err());
    assert!(fs::rename(&a, tmp.path().join("c")).is_err());
    assert!(fs::rename(&b, &a).is_err());
    // Le dossier non plus : le chemin mènerait ailleurs.
    let moved = tmp.path().with_extension("ailleurs");
    assert!(fs::rename(tmp.path(), &moved).is_err());
    drop(locked);
    fs::write(&a, b"autre").unwrap();
}

#[cfg(windows)]
#[test]
fn file_already_open_for_writing_is_refused() {
    let tmp = TempDir::new().unwrap();
    let [a] = files(&tmp, ["a"]);
    let writer = OpenOptions::new().append(true).open(&a).unwrap();
    let error = LockedFile::open(&a).unwrap_err();
    assert!(error.to_string().contains("autre programme"), "{error:#}");
    drop(writer);
    LockedFile::open(&a).unwrap();
}

/// Le verrou protège le fichier, pas une jonction placée plus haut dans son chemin.
#[cfg(windows)]
#[test]
fn path_redirected_by_a_junction_is_detected() {
    let tmp = TempDir::new().unwrap();
    let junction = tmp.path().join("lien");
    let redirect = |name: &str| {
        let target = tmp.path().join(name);
        fs::create_dir(&target).unwrap();
        fs::write(target.join("a"), name).unwrap();
        let created = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&junction, &target])
            .output()
            .unwrap();
        assert!(created.status.success());
        target.join("a")
    };
    let first = redirect("un");
    let locked = LockedFile::open(&junction.join("a")).unwrap();
    fs::remove_dir(&junction).unwrap();
    let second = redirect("deux");

    let error = locked.destroy(None).unwrap_err();
    assert!(error.to_string().contains("remplacé"), "{error:#}");
    assert_eq!(fs::read(first).unwrap(), b"un");
    assert_eq!(fs::read(second).unwrap(), b"deux");
}
