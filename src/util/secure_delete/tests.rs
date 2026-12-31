use super::*;
use tempfile::TempDir;

fn make_file(dir: &TempDir, name: &str, content: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap();
    path
}

// ── Comportement observable ───────────────────────────────────────────────

#[test]
fn secure_delete_removes_file() {
    let tmp = TempDir::new().unwrap();
    let f = make_file(&tmp, "secret.txt", b"very secret data");
    assert!(f.exists());
    secure_delete(&f).unwrap();
    assert!(!f.exists());
}

#[test]
fn secure_delete_empty_file() {
    let tmp = TempDir::new().unwrap();
    let f = make_file(&tmp, "empty.bin", b"");
    secure_delete(&f).unwrap();
    assert!(!f.exists());
}

#[test]
fn secure_delete_nonexistent_returns_error() {
    let p = Path::new("/tmp/__cryptfile_nonexistent_xyz__");
    assert!(secure_delete(p).is_err());
}

#[test]
fn secure_delete_large_file() {
    let tmp = TempDir::new().unwrap();
    let data: Vec<u8> = (0..2_000_000u32).map(|i| (i % 256) as u8).collect();
    let f = make_file(&tmp, "large.bin", &data);
    secure_delete(&f).unwrap();
    assert!(!f.exists());
}

#[test]
fn read_only_files_are_removed_too() {
    let tmp = TempDir::new().unwrap();
    for content in [&b"protected"[..], b""] {
        let f = make_file(&tmp, "lecture-seule.json", content);
        let mut permissions = fs::metadata(&f).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&f, permissions).unwrap();
        secure_delete(&f).unwrap();
        assert!(!f.exists());
    }
}

// ── Vérification de l'écrasement ──────────────────────────────────────────

#[test]
fn overwrite_random_changes_content() {
    let tmp = TempDir::new().unwrap();
    let original = vec![0xABu8; 4096];
    let f = make_file(&tmp, "test.bin", &original);
    let file = fs::OpenOptions::new().write(true).open(&f).unwrap();
    overwrite_random(&file, 4096, None).unwrap();
    let after = fs::read(&f).unwrap();
    assert_eq!(after.len(), original.len()); // Taille inchangée.
    // Avec 4096 octets aléatoires, la probabilité que tout soit 0xAB est 256^-4096.
    assert_ne!(after, original);
    // Pas un remplissage uniforme.
    assert_ne!(after, vec![0x00u8; 4096]);
    assert_ne!(after, vec![0xFFu8; 4096]);
}

#[test]
fn truncate_sets_size_to_zero() {
    let tmp = TempDir::new().unwrap();
    let f = make_file(&tmp, "test.bin", b"some content");
    let file = fs::OpenOptions::new().write(true).open(&f).unwrap();
    truncate_to_zero(&file).unwrap();
    assert_eq!(fs::metadata(&f).unwrap().len(), 0);
    assert!(f.exists()); // Toujours présent, juste vide.
}

// ── Une seule passe ───────────────────────────────────────────────────────

#[test]
fn overwrite_passes_is_one() {
    // Vérification explicite que nous n'effectuons pas de passes multiples inutiles.
    assert_eq!(OVERWRITE_PASSES, 1);
}

// ── Nom aléatoire ─────────────────────────────────────────────────────────

#[test]
fn anonymous_path_is_in_same_directory() {
    let original = Path::new("/tmp/secret_file.txt");
    let anon = anonymous_path(original);
    assert_eq!(anon.parent().unwrap(), Path::new("/tmp"));
    assert_ne!(anon.file_name(), original.file_name());
    assert_eq!(anon.file_name().unwrap().len(), 16);
}

#[test]
fn two_anonymous_paths_differ() {
    let p = Path::new("/tmp/test.bin");
    assert_ne!(anonymous_path(p), anonymous_path(p));
}

// ── Avec progress bar ─────────────────────────────────────────────────────

#[test]
fn secure_delete_with_progress_removes_file() {
    use indicatif::ProgressBar;
    let tmp = TempDir::new().unwrap();
    let f = make_file(&tmp, "prog.bin", &vec![0x11u8; 2048]);
    let pb = ProgressBar::new(2048 * OVERWRITE_PASSES as u64);
    secure_delete_with_progress(&f, Some(&pb)).unwrap();
    assert!(!f.exists());
    assert_eq!(pb.position(), 2048);
}

// ── Dossiers vides ────────────────────────────────────────────────────────

#[test]
fn empty_tree_is_removed_even_read_only() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("d");
    fs::create_dir_all(dir.join("sous").join("vide")).unwrap();
    // Sous Unix, un dossier protégé interdit de modifier son contenu.
    #[cfg(windows)]
    {
        let mut permissions = fs::metadata(dir.join("sous")).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(dir.join("sous"), permissions).unwrap();
    }
    remove_empty_tree(&dir).unwrap();
    assert!(!dir.exists());
}

#[test]
fn remaining_file_is_never_removed_with_the_folders() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("d");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("nouveau"), b"important").unwrap();
    assert!(remove_empty_tree(&dir).is_err());
    assert_eq!(fs::read(dir.join("nouveau")).unwrap(), b"important");
}

#[cfg(unix)]
#[test]
fn link_is_removed_without_touching_its_target() {
    let tmp = TempDir::new().unwrap();
    let (dir, target) = (tmp.path().join("d"), tmp.path().join("cible"));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(target.join("a"), b"important").unwrap();
    std::os::unix::fs::symlink(&target, dir.join("lien")).unwrap();
    remove_empty_tree(&dir).unwrap();
    assert!(!dir.exists());
    assert_eq!(fs::read(target.join("a")).unwrap(), b"important");
}

/// Une jonction ne demande pas de droits particuliers, contrairement à un lien.
#[cfg(windows)]
#[test]
fn junction_is_removed_without_touching_its_target() {
    let tmp = TempDir::new().unwrap();
    let (dir, target) = (tmp.path().join("d"), tmp.path().join("cible"));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(target.join("a"), b"important").unwrap();
    let created = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .args([dir.join("lien"), target.clone()])
        .output()
        .unwrap();
    assert!(created.status.success());

    assert!(crate::util::list_files(&dir).unwrap().is_empty());
    remove_empty_tree(&dir).unwrap();
    assert!(!dir.exists());
    assert_eq!(fs::read(target.join("a")).unwrap(), b"important");
}
