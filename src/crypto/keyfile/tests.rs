use super::*;
use std::io::Write;
use tempfile::NamedTempFile;

fn make_tempfile(content: &[u8]) -> NamedTempFile {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(content).unwrap();
    f
}

#[test]
fn ordered_is_deterministic() {
    let f = make_tempfile(b"contenu keyfile A");
    let k1 = hash_keyfiles_ordered(&[f.path()]).unwrap();
    let k2 = hash_keyfiles_ordered(&[f.path()]).unwrap();
    assert_eq!(&k1.0[..], &k2.0[..]);
}

#[test]
fn ordered_is_order_sensitive() {
    let f1 = make_tempfile(b"fichier 1");
    let f2 = make_tempfile(b"fichier 2");

    let k_ab = hash_keyfiles_ordered(&[f1.path(), f2.path()]).unwrap();
    let k_ba = hash_keyfiles_ordered(&[f2.path(), f1.path()]).unwrap();
    assert_ne!(&k_ab.0[..], &k_ba.0[..]);
}

#[test]
fn unordered_is_order_insensitive() {
    let f1 = make_tempfile(b"fichier 1");
    let f2 = make_tempfile(b"fichier 2");

    let k_ab = hash_keyfiles_unordered(&[f1.path(), f2.path()]).unwrap();
    let k_ba = hash_keyfiles_unordered(&[f2.path(), f1.path()]).unwrap();
    assert_eq!(&k_ab.0[..], &k_ba.0[..]);
}

#[test]
fn ordered_has_no_boundary_ambiguity() {
    // ("ab", "c") et ("a", "bc") concatènent les mêmes bytes : l'encodage
    // longueur ‖ contenu doit produire des clés différentes.
    let ab = make_tempfile(b"ab");
    let c = make_tempfile(b"c");
    let a = make_tempfile(b"a");
    let bc = make_tempfile(b"bc");

    let k1 = hash_keyfiles_ordered(&[ab.path(), c.path()]).unwrap();
    let k2 = hash_keyfiles_ordered(&[a.path(), bc.path()]).unwrap();
    assert_ne!(&k1.0[..], &k2.0[..]);
}

#[test]
fn unordered_rejects_duplicate_content() {
    let f = make_tempfile(b"keyfile unique");
    // Le même fichier deux fois s'annulerait par XOR → rejet explicite.
    let err = match hash_keyfiles_unordered(&[f.path(), f.path()]) {
        Err(e) => e,
        Ok(_) => panic!("le doublon aurait dû être rejeté"),
    };
    assert!(err.to_string().contains("identique"));
}

#[test]
fn unordered_rejects_same_content_different_files() {
    let f1 = make_tempfile(b"meme contenu");
    let f2 = make_tempfile(b"meme contenu");
    assert!(hash_keyfiles_unordered(&[f1.path(), f2.path()]).is_err());
}

#[test]
fn different_content_gives_different_key() {
    let f1 = make_tempfile(b"contenu A");
    let f2 = make_tempfile(b"contenu B");
    let k1 = hash_keyfiles_ordered(&[f1.path()]).unwrap();
    let k2 = hash_keyfiles_ordered(&[f2.path()]).unwrap();
    assert_ne!(&k1.0[..], &k2.0[..]);
}

#[test]
fn mix_into_master_is_reversible() {
    let f = make_tempfile(b"mon keyfile");
    let kf_key = hash_keyfiles_ordered(&[f.path()]).unwrap();

    let original_master = [0xAAu8; 32];
    let mut master = original_master;

    mix_into_master(&mut master, &kf_key);
    assert_ne!(master, original_master); // Le mix a modifié la clé.

    mix_into_master(&mut master, &kf_key); // XOR deux fois = identité.
    assert_eq!(master, original_master);
}

#[test]
fn verification_hash_is_deterministic() {
    let f = make_tempfile(b"keyfile");
    let master = [0x77u8; 32];
    let k1 = hash_keyfiles_ordered(&[f.path()]).unwrap();
    let k2 = hash_keyfiles_ordered(&[f.path()]).unwrap();
    assert_eq!(
        keyfile_verification_hash(&master, &k1),
        keyfile_verification_hash(&master, &k2)
    );
}

#[test]
fn verification_hash_depends_on_master_key() {
    // Sans la clé maître (donc sans mot de passe + Argon2id), le hash de
    // vérification ne fournit aucun oracle pour tester des keyfiles.
    let f = make_tempfile(b"keyfile");
    let k = hash_keyfiles_ordered(&[f.path()]).unwrap();
    assert_ne!(
        keyfile_verification_hash(&[0x11u8; 32], &k),
        keyfile_verification_hash(&[0x22u8; 32], &k)
    );
}

#[test]
fn empty_keyfile_returns_error() {
    let f = make_tempfile(b"");
    assert!(hash_keyfiles_ordered(&[f.path()]).is_err());
}

#[test]
fn generated_keyfiles_are_random_and_usable() {
    let tmp = tempfile::TempDir::new().unwrap();
    let a = generate_keyfile(tmp.path()).unwrap();
    let b = generate_keyfile(tmp.path()).unwrap();
    let content = std::fs::read(&a).unwrap();
    assert_eq!(content.len(), GENERATED_LEN);
    assert_ne!(content, [0u8; GENERATED_LEN]);
    assert_ne!(content, std::fs::read(&b).unwrap());
    assert!(!hash_keyfiles_unordered(&[a, b]).unwrap().is_zero());
    assert!(generate_keyfile(&tmp.path().join("absent")).is_err());
}

#[cfg(unix)]
#[test]
fn generated_keyfile_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::TempDir::new().unwrap();
    let path = generate_keyfile(tmp.path()).unwrap();
    let mode = std::fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
