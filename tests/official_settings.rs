//! Vérification avec les réglages réellement utilisés par l'interface.

use std::fs;

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::{DecryptConfig, EncryptConfig, decrypt, encrypt, encrypt_dir};
use cryptfile::pipeline::{verify_decrypted, verify_encrypted};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[test]
fn standard_and_paranoid_files_are_verified_exactly() {
    let password = Zeroizing::new(b"motdepasse".to_vec());
    let configs = [
        (Flags::empty(), KdfParams::standard()),
        (Flags::PARANOID, KdfParams::paranoid()),
    ]
    .map(|(flags, kdf_params)| EncryptConfig {
        password: password.clone(),
        flags,
        kdf_params,
        ..Default::default()
    });
    let decryption = DecryptConfig {
        password,
        ..Default::default()
    };

    for (config, other) in [(&configs[0], &configs[1]), (&configs[1], &configs[0])] {
        let tmp = TempDir::new().unwrap();
        let [file, dir, enc] = ["a", "d", "enc"].map(|name| tmp.path().join(name));
        fs::write(&file, b"secret").unwrap();
        fs::create_dir_all(dir.join("vide")).unwrap();
        encrypt(&file, &enc, config, None).unwrap();
        verify_encrypted(&file, &enc, config).unwrap();
        // Un fichier valable, mais avec les réglages de l'autre mode.
        assert!(verify_encrypted(&file, &enc, other).is_err());
        let out = tmp.path().join("sortie");
        decrypt(&enc, &out, &decryption, None).unwrap();
        verify_decrypted(&out, &enc, &decryption).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"secret");

        fs::remove_file(&enc).unwrap();
        encrypt_dir(&dir, &enc, config, None).unwrap();
        verify_encrypted(&dir, &enc, config).unwrap();
    }
}
