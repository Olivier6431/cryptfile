use super::*;
use std::path::PathBuf;

use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::crypto::kdf::KdfParams;

fn fast_config(content: &[u8], tmp: &TempDir) -> (PathBuf, PathBuf, EncryptConfig) {
    let input = tmp.path().join("plain.bin");
    let output = tmp.path().join("encrypted.crypt");
    fs::write(&input, content).unwrap();
    let cfg = EncryptConfig {
        password: Zeroizing::new(b"password_test".to_vec()),
        kdf_params: KdfParams {
            memory_kib: 64,
            iterations: 2,
            parallelism: 1,
        },
        ..Default::default()
    };
    (input, output, cfg)
}

#[test]
fn encrypt_creates_output_file() {
    let tmp = TempDir::new().unwrap();
    let (input, output, cfg) = fast_config(b"Hello, cryptfile!", &tmp);
    encrypt(&input, &output, &cfg, None).unwrap();
    assert!(output.exists());
}

#[test]
fn encrypted_file_larger_than_plaintext() {
    let tmp = TempDir::new().unwrap();
    let plaintext = b"Some test data for encryption";
    let (input, output, cfg) = fast_config(plaintext, &tmp);
    encrypt(&input, &output, &cfg, None).unwrap();
    let enc_size = fs::metadata(&output).unwrap().len();
    assert!(enc_size > plaintext.len() as u64);
}

#[test]
fn two_encryptions_produce_different_output() {
    // Chaque chiffrement génère des salts/nonces aléatoires.
    let tmp = TempDir::new().unwrap();
    let plaintext = b"Determinism test";
    let (input, out1, cfg) = fast_config(plaintext, &tmp);
    let out2 = tmp.path().join("enc2.crypt");
    encrypt(&input, &out1, &cfg, None).unwrap();
    encrypt(&input, &out2, &cfg, None).unwrap();
    assert_ne!(fs::read(&out1).unwrap(), fs::read(&out2).unwrap());
}

#[test]
fn encrypt_with_reed_solomon() {
    let tmp = TempDir::new().unwrap();
    let (input, output, mut cfg) = fast_config(b"RS test data", &tmp);
    cfg.flags = Flags::REED_SOLOMON;
    encrypt(&input, &output, &cfg, None).unwrap();
    assert!(output.exists());
}

#[test]
fn encrypt_with_compression() {
    let tmp = TempDir::new().unwrap();
    // Données répétitives = bonne compression.
    let data = vec![b'A'; 10_000];
    let (input, output, mut cfg) = fast_config(&data, &tmp);
    cfg.flags = Flags::COMPRESSED;
    encrypt(&input, &output, &cfg, None).unwrap();
    assert!(output.exists());
}

#[test]
fn encrypt_empty_file() {
    let tmp = TempDir::new().unwrap();
    let (input, output, cfg) = fast_config(b"", &tmp);
    encrypt(&input, &output, &cfg, None).unwrap();
    assert!(output.exists());
}

#[test]
fn encrypt_padded_hides_size() {
    let tmp = TempDir::new().unwrap();
    let (input, output, mut cfg) = fast_config(b"petit secret", &tmp);
    cfg.flags = Flags::PADDED;
    encrypt(&input, &output, &cfg, None).unwrap();
    // La sortie est nettement plus grande que le plaintext + en-tête.
    let enc_size = fs::metadata(&output).unwrap().len();
    assert!(enc_size > 200);
}

#[test]
fn encrypt_with_comment() {
    let tmp = TempDir::new().unwrap();
    let (input, output, mut cfg) = fast_config(b"data", &tmp);
    cfg.comment = "Mon fichier secret".to_string();
    encrypt(&input, &output, &cfg, None).unwrap();
    assert!(output.exists());
}
