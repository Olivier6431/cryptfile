//! Le fichier chiffré doit être celui qui a été demandé, pas seulement lisible.

use super::*;
use crate::pipeline::encrypt::encrypt_stream;

fn refusal<T: std::fmt::Debug>(result: Result<T>) -> String {
    format!("{:#}", result.unwrap_err())
}

#[test]
fn different_settings_are_refused_even_with_the_same_content() {
    let tmp = TempDir::new().unwrap();
    let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&source, b"secret").unwrap();
    let asked = config(Flags::empty());

    let mut others = Vec::new();
    for change in [
        |kdf: &mut KdfParams| kdf.memory_kib *= 2,
        |kdf: &mut KdfParams| kdf.iterations += 1,
        |kdf: &mut KdfParams| kdf.parallelism += 1,
    ] {
        let mut other = asked.clone();
        change(&mut other.kdf_params);
        others.push(other);
    }
    others.push(config(Flags::COMPRESSED));
    others.push(EncryptConfig {
        comment: "autre".into(),
        ..asked.clone()
    });
    for mut other in others {
        other.overwrite = true;
        encrypt(&source, &enc, &other, None).unwrap();
        verify_encrypted(&source, &enc, &other).unwrap();
        let message = refusal(verify_encrypted(&source, &enc, &asked));
        assert!(message.contains("réglages choisis"), "{message}");
    }
}

/// L'accord pour un fichier coûteux ne vaut pas pour un fichier plus coûteux.
#[test]
fn accepted_cost_cannot_be_raised() {
    let tmp = TempDir::new().unwrap();
    let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&source, b"secret").unwrap();
    encrypt(&source, &enc, &config(Flags::empty()), None).unwrap();
    let bytes = fs::read(&enc).unwrap();
    let mut header = Header::read_from(&mut &bytes[..]).unwrap();
    let body = header.encoded_size();
    header.argon2_mem_kib = 2 * KdfParams::paranoid().memory_kib;
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[body..]);
    fs::write(&enc, forged).unwrap();

    let mut heavy = config(Flags::empty());
    heavy.kdf_params.memory_kib = KdfParams::paranoid().memory_kib + 8;
    let message = refusal(verify_encrypted(&source, &enc, &heavy));
    assert!(message.contains("réglages choisis"), "{message}");
}

/// Des octets quelconques coûteraient l'essai de deux enveloppes.
#[test]
fn deniability_must_match_before_any_costly_attempt() {
    let tmp = TempDir::new().unwrap();
    let (source, enc) = (tmp.path().join("a"), tmp.path().join("a.crypt"));
    fs::write(&source, b"secret").unwrap();
    fs::write(&enc, [0x5A; 500]).unwrap();
    let message = refusal(verify_encrypted(&source, &enc, &config(Flags::empty())));
    assert!(message.contains("réglages choisis"), "{message}");

    fs::remove_file(&enc).unwrap();
    encrypt(&source, &enc, &config(Flags::empty()), None).unwrap();
    let deniable = EncryptConfig {
        deniable: true,
        ..config(Flags::empty())
    };
    let message = refusal(verify_encrypted(&source, &enc, &deniable));
    assert!(message.contains("réglages choisis"), "{message}");
}

/// Chiffre une archive fabriquée, puis la compare à `source`.
fn verify_forged(source: &Path, tar: &[u8]) -> Result<()> {
    let tmp = TempDir::new().unwrap();
    let enc = tmp.path().join("enc");
    let config = config(Flags::ARCHIVE);
    encrypt_stream(&mut &tar[..], &enc, &config, None).unwrap();
    let decryption = DecryptConfig {
        password: config.password.clone(),
        ..Default::default()
    };
    // Sans réglages imposés : seuls les contrôles du contenu s'appliquent.
    // Le verrou est rendu avant la suppression du dossier temporaire.
    verify_decrypted(source, &enc, &decryption).map(drop)
}

#[test]
fn empty_archive_never_stands_for_a_file() {
    let tmp = TempDir::new().unwrap();
    let source = tmp.path().join("important");
    fs::write(&source, b"contenu").unwrap();
    let message = refusal(verify_forged(&source, &[0; 1024]));
    assert!(message.contains("même type"), "{message}");
}

#[test]
fn archive_entries_must_match_exactly() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("d");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("a"), b"a").unwrap();
    let archive = |entries: &[(&str, tar::EntryType)]| {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, kind) in entries {
            let mut header = tar::Header::new_gnu();
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_entry_type(*kind);
            let content: &[u8] = if kind.is_file() { b"a" } else { b"" };
            header.set_size(crate::util::to_u64(content.len()));
            header.set_cksum();
            builder.append(&header, content).unwrap();
        }
        builder.into_inner().unwrap()
    };
    let (file, special) = (tar::EntryType::Regular, tar::EntryType::Fifo);

    verify_forged(&dir, &archive(&[("a", file)])).unwrap();
    for (entries, expected) in [
        (vec![], "Absent de l'archive"),
        (vec![("a", special)], "Élément spécial"),
        (vec![("a", file), ("b", file)], "inaccessible"),
        (vec![("../d/a", file)], "Chemin interdit"),
        (vec![("a", tar::EntryType::Directory)], "Un lien remplace"),
    ] {
        let message = refusal(verify_forged(&dir, &archive(&entries)));
        assert!(message.contains(expected), "{expected} : {message}");
    }
    // Sous Windows, le verrou du premier bloque déjà le second.
    assert!(verify_forged(&dir, &archive(&[("a", file), ("a", file)])).is_err());
}
