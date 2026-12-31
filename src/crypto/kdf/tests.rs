use super::*;

fn test_password() -> &'static [u8] {
    b"mot_de_passe_test_1234"
}

fn test_salt() -> [u8; 32] {
    [0x42u8; 32]
}

fn fast_params() -> KdfParams {
    KdfParams {
        memory_kib: 64,
        iterations: 2,
        parallelism: 1,
    }
}

#[test]
fn derive_master_key_is_deterministic() {
    let p = fast_params();
    let k1 = derive_master_key(test_password(), &test_salt(), &p).unwrap();
    let k2 = derive_master_key(test_password(), &test_salt(), &p).unwrap();
    assert_eq!(&k1.0[..], &k2.0[..]);
}

#[test]
fn different_passwords_give_different_keys() {
    let p = fast_params();
    let k1 = derive_master_key(b"password_a", &test_salt(), &p).unwrap();
    let k2 = derive_master_key(b"password_b", &test_salt(), &p).unwrap();
    assert_ne!(&k1.0[..], &k2.0[..]);
}

#[test]
fn different_salts_give_different_keys() {
    let p = fast_params();
    let k1 = derive_master_key(test_password(), &[0x01u8; 32], &p).unwrap();
    let k2 = derive_master_key(test_password(), &[0x02u8; 32], &p).unwrap();
    assert_ne!(&k1.0[..], &k2.0[..]);
}

#[test]
fn subkeys_are_deterministic() {
    let p = fast_params();
    let master = derive_master_key(test_password(), &test_salt(), &p).unwrap();
    let hkdf_salt = [0xABu8; 32];
    let s1 = derive_subkeys(&master, &hkdf_salt).unwrap();
    let s2 = derive_subkeys(&master, &hkdf_salt).unwrap();
    assert_eq!(&s1.chacha_key[..], &s2.chacha_key[..]);
    assert_eq!(&s1.aes_key[..], &s2.aes_key[..]);
    assert_eq!(&s1.mac_key[..], &s2.mac_key[..]);
}

#[test]
fn all_subkeys_are_distinct() {
    let p = fast_params();
    let master = derive_master_key(test_password(), &test_salt(), &p).unwrap();
    let s = derive_subkeys(&master, &[0xABu8; 32]).unwrap();
    assert_ne!(&s.chacha_key[..], &s.aes_key[..]);
    assert_ne!(&s.chacha_key[..], &s.mac_key[..]);
    assert_ne!(&s.aes_key[..], &s.mac_key[..]);
}

#[test]
fn verification_hash_is_deterministic() {
    let p = fast_params();
    let k = derive_master_key(test_password(), &test_salt(), &p).unwrap();
    assert_eq!(
        password_verification_hash(&k),
        password_verification_hash(&k)
    );
}

#[test]
fn verification_hash_differs_for_different_keys() {
    let p = fast_params();
    let k1 = derive_master_key(b"pass_a", &test_salt(), &p).unwrap();
    let k2 = derive_master_key(b"pass_b", &test_salt(), &p).unwrap();
    assert_ne!(
        password_verification_hash(&k1),
        password_verification_hash(&k2)
    );
}
