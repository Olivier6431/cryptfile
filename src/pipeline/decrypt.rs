//! Pipeline de déchiffrement en streaming.
//!
//! ## Stratégie de sécurité
//!
//! 1. **Détection rapide d'un mauvais mot de passe** via le hash de vérification
//!    stocké dans l'en-tête (évite un Argon2id coûteux inutile).
//! 2. **Déchiffrement dans un fichier temporaire** : le fichier de sortie final
//!    n'est jamais créé si le MAC global est invalide.
//! 3. **MAC global vérifié en fin de stream** : protège contre la troncature et
//!    l'injection silencieuse de chunks.
//! 4. **Chaque chunk authentifié par AEAD** (XChaCha20-Poly1305 / AES-256-GCM) :
//!    toute altération est détectée immédiatement, sans écrire de données corrompues.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{cipher, envelope, keyfile, kdf};
use crate::format::ecc;
use crate::format::header::{Flags, Header, MAGIC};
use crate::pipeline::archive;

// ─── Config publique ─────────────────────────────────────────────────────────

pub struct DecryptConfig {
    /// Mot de passe, zéroïsé automatiquement à la libération.
    pub password: Zeroizing<Vec<u8>>,
    pub keyfiles: Vec<PathBuf>,
    pub keyfile_ordered: bool,
}

// ─── Point d'entrée public ────────────────────────────────────────────────────

/// Déchiffre `input` vers `output`.
///
/// Détecte automatiquement le format : magic cryptfile en clair → fichier
/// normal ; sinon, tentative d'ouverture comme enveloppe déniable
/// (sel + nonce bruts puis flux XChaCha20, voir `crypto::envelope`).
///
/// Écrit le résultat dans un fichier temporaire `<output>.decrypt.tmp`,
/// vérifie le MAC global, puis déplace/décompresse/extrait vers `output`.
/// En cas d'erreur, le fichier temporaire est supprimé automatiquement.
pub fn decrypt(
    input: &Path,
    output: &Path,
    config: &DecryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let input_file = File::open(input)
        .with_context(|| format!("Impossible d'ouvrir : {}", input.display()))?;
    let input_size = input_file
        .metadata()
        .context("Lecture des métadonnées")?
        .len();
    let mut reader = BufReader::new(input_file);

    let mut prefix = [0u8; MAGIC.len()];
    reader
        .read_exact(&mut prefix)
        .with_context(|| format!("Fichier trop court : {}", input.display()))?;

    if prefix == MAGIC {
        // Fichier cryptfile en clair (seekable). Retrancher un éventuel padding
        // de taille : on lit les flags de l'en-tête, puis le trailer en fin de
        // fichier si le flag PADDED est présent.
        drop(reader);
        let mut file = File::open(input)
            .with_context(|| format!("Réouverture de : {}", input.display()))?;
        let flags = {
            let mut hr = BufReader::new(&file);
            Header::read_from(&mut hr).context("Lecture de l'en-tête")?.flags
        };

        let mut effective_size = input_size;
        if flags.contains(Flags::PADDED) {
            file.seek(SeekFrom::End(-8)).context("Seek du trailer de padding")?;
            let mut t = [0u8; 8];
            file.read_exact(&mut t).context("Lecture du trailer de padding")?;
            let total_pad = u64::from_le_bytes(t);
            anyhow::ensure!(
                (8..=input_size).contains(&total_pad),
                "Trailer de padding invalide : fichier corrompu"
            );
            effective_size = input_size - total_pad;
        }

        file.seek(SeekFrom::Start(0)).context("Retour au début du fichier")?;
        let mut r = BufReader::new(file);
        decrypt_stream(&mut r, effective_size, output, config, progress)
    } else {
        // Pas de magic : peut-être une enveloppe déniable (indiscernable
        // d'octets aléatoires). On dérive la clé d'enveloppe et on tente.
        anyhow::ensure!(
            input_size > envelope::OVERHEAD,
            "Pas un fichier cryptfile (magic absent) et trop court pour une enveloppe déniable"
        );
        let mut salt = [0u8; envelope::SALT_LEN];
        let mut env_nonce = [0u8; envelope::NONCE_LEN];
        {
            let mut head = prefix.as_slice().chain(&mut reader);
            head.read_exact(&mut salt).context("Lecture du sel d'enveloppe")?;
        }
        reader
            .read_exact(&mut env_nonce)
            .context("Lecture du nonce d'enveloppe")?;

        let cipher = envelope::envelope_cipher(&config.password, &salt, &env_nonce)?;
        let mut dec_reader = envelope::CipherReader::new(reader, cipher);
        decrypt_stream(
            &mut dec_reader,
            input_size - envelope::OVERHEAD,
            output,
            config,
            progress,
        )
        .context(
            "Ni un fichier cryptfile en clair, ni une enveloppe déniable \
             déchiffrable avec ce mot de passe",
        )
    }
}

/// Déchiffre un flux cryptfile (en-tête compris) de `total_size` bytes.
fn decrypt_stream<R: Read>(
    reader: &mut R,
    total_size: u64,
    output: &Path,
    config: &DecryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    // ── 1. Lecture de l'en-tête (RS-décodé et réparé si besoin) ─────────────
    let header = Header::read_from(reader).context("Lecture de l'en-tête")?;
    let header_size = header.encoded_size() as u64;

    if total_size < header_size + 32 {
        anyhow::bail!(
            "Fichier trop petit pour contenir des données chiffrées ({} bytes)",
            total_size
        );
    }

    // ── 2. Dérivation de clé ─────────────────────────────────────────────────
    // Bornes strictes sur les paramètres lus du header : un fichier forgé
    // pourrait sinon demander des Gio de mémoire Argon2id (déni de service).
    let kdf_params = header.kdf_params();
    kdf_params
        .validate()
        .context("Paramètres KDF de l'en-tête hors limites : fichier corrompu ou forgé")?;
    let mut master_key = kdf::derive_master_key(&config.password, &header.argon2_salt, &kdf_params)
        .context("Dérivation Argon2id échouée")?;

    // ── 3. Keyfiles ──────────────────────────────────────────────────────────
    if header.flags.contains(Flags::KEYFILE) {
        if config.keyfiles.is_empty() {
            anyhow::bail!("Ce fichier nécessite un keyfile (flag KEYFILE présent dans l'en-tête)");
        }
        let kf_key = if header.flags.contains(Flags::KEYFILE_ORDERED) {
            keyfile::hash_keyfiles_ordered(&config.keyfiles)?
        } else {
            keyfile::hash_keyfiles_unordered(&config.keyfiles)?
        };
        // La vérification dépend de la clé maître pré-mix : un échec ne peut
        // pas être attribué à un facteur précis (c'est voulu — une attribution
        // exacte serait un oracle sur chaque facteur pris isolément).
        let kf_hash = keyfile::keyfile_verification_hash(&master_key.0, &kf_key);
        if !constant_eq(&kf_hash, &header.keyfile_hash) {
            anyhow::bail!("Keyfile ou mot de passe incorrect");
        }
        keyfile::mix_into_master(&mut master_key.0, &kf_key);
    }

    // ── 4. Vérification rapide du mot de passe ───────────────────────────────
    let computed_key_hash = kdf::password_verification_hash(&master_key);
    if !constant_eq(&computed_key_hash, &header.key_hash) {
        anyhow::bail!("Mot de passe incorrect");
    }

    // ── 5. Sous-clés ─────────────────────────────────────────────────────────
    let subkeys = kdf::derive_subkeys(&master_key, &header.hkdf_salt)
        .context("Dérivation HKDF échouée")?;
    master_key.0.zeroize();

    // ── 6. Déchiffrement dans un fichier temporaire ──────────────────────────
    let temp_path = temp_output_path(output);
    let temp_guard = TempGuard::new(temp_path.clone());

    let chunks_len = total_size - header_size - 32; // bytes total de la section chunks
    decrypt_chunks(reader, &temp_path, chunks_len, &header, &subkeys, progress)
        .context("Déchiffrement échoué")?;

    // ── 7. Extraction / décompression / déplacement vers la destination ──────
    if header.flags.contains(Flags::ARCHIVE) {
        // Le plaintext est une archive tar d'un dossier : `output` est le
        // dossier d'extraction (créé si absent). Le MAC a déjà été vérifié.
        let tar_file = File::open(&temp_path).context("Réouverture de l'archive déchiffrée")?;
        if header.flags.contains(Flags::COMPRESSED) {
            archive::untar(flate2::read::GzDecoder::new(BufReader::new(tar_file)), output)?;
        } else {
            archive::untar(BufReader::new(tar_file), output)?;
        }
        let _ = fs::remove_file(&temp_path);
    } else if header.flags.contains(Flags::COMPRESSED) {
        decompress_file(&temp_path, output).context("Décompression gzip échouée")?;
        let _ = fs::remove_file(&temp_path);
    } else {
        move_file(&temp_path, output)
            .with_context(|| format!("Impossible de déplacer vers : {}", output.display()))?;
        // F1 : durabilité du fichier déchiffré (l'extraction dossier crée de
        // multiples fichiers — non couverte ici).
        crate::util::fsync_path(output).context("fsync du fichier déchiffré")?;
    }

    temp_guard.commit();
    Ok(())
}

// ─── Déchiffrement des chunks ─────────────────────────────────────────────────

fn decrypt_chunks<R: Read>(
    reader: &mut R,
    output: &Path,
    chunks_total_bytes: u64,
    header: &Header,
    subkeys: &kdf::SubKeys,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let mut writer = BufWriter::new(
        File::create(output).with_context(|| format!("Création temp : {}", output.display()))?,
    );

    // MAC global : doit correspondre au tag de 32 bytes en fin de fichier.
    // Couvre l'en-tête complet (la re-sérialisation est canonique, donc
    // identique aux bytes du disque déjà validés par le checksum), puis
    // chaque `[ct_len || encoded_chunk]`.
    let mut mac_hasher = blake3::Hasher::new_keyed(&subkeys.mac_key);
    mac_hasher.update(&header.to_bytes()?);

    let mut xchacha_nonce = header.xchacha_nonce;
    let mut aes_nonce = header.aes_nonce;
    let mut chunk_index = 0u64;
    let mut bytes_consumed = 0u64;

    let rs_enabled = header.flags.contains(Flags::REED_SOLOMON);

    while bytes_consumed < chunks_total_bytes {
        // ── Lire la longueur du ciphertext original ──────────────────────────
        // Avec RS : champ encodé sur 12 bytes (4 + 8 de parité), réparable
        // jusqu'à 4 bytes corrompus. Sans RS : 4 bytes bruts.
        let len_buf: [u8; 4] = if rs_enabled {
            let mut enc_len = [0u8; crate::pipeline::encrypt::CT_LEN_RS_BYTES];
            reader.read_exact(&mut enc_len).context("Lecture ct_len (RS)")?;
            bytes_consumed += enc_len.len() as u64;
            let (decoded, repaired) = ecc::decode_short(&enc_len)
                .with_context(|| format!("ct_len irrécupérable (chunk {chunk_index})"))?;
            if repaired {
                eprintln!("[RS] champ ct_len réparé (chunk {chunk_index})");
            }
            decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("ct_len décodé de taille inattendue"))?
        } else {
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf).context("Lecture ct_len")?;
            bytes_consumed += 4;
            buf
        };
        let ct_len = u32::from_le_bytes(len_buf) as usize;

        // Borne stricte : un chunk légitime ne dépasse jamais CHUNK_SIZE plus
        // deux tags AEAD (cascade paranoïaque). Protège contre une allocation
        // géante sur fichier forgé, avant toute vérification du MAC.
        const MAX_CT_LEN: usize =
            crate::pipeline::encrypt::CHUNK_SIZE + 2 * cipher::AEAD_TAG_SIZE;
        anyhow::ensure!(
            ct_len <= MAX_CT_LEN,
            "Chunk invalide (ct_len = {ct_len} bytes, max {MAX_CT_LEN}) : fichier corrompu ou forgé"
        );

        // ── Lire les données encodées ────────────────────────────────────────
        // Avec RS : taille = ⌈ct_len / 128⌉ × 136 ; sans RS : taille = ct_len.
        let data_len = if header.flags.contains(Flags::REED_SOLOMON) {
            ct_len.div_ceil(ecc::DATA_BYTES) * ecc::ENCODED_BYTES
        } else {
            ct_len
        };
        let mut data = vec![0u8; data_len];
        reader.read_exact(&mut data).context("Lecture chunk encodé")?;
        bytes_consumed += data_len as u64;

        // ── Décodage Reed-Solomon (avec réparation) ─────────────────────────
        let ciphertext: Vec<u8> = if header.flags.contains(Flags::REED_SOLOMON) {
            let result = ecc::decode_slice(&data).context("Décodage RS échoué")?;
            if !result.repaired_blocks.is_empty() {
                eprintln!(
                    "[RS] {} bloc(s) réparé(s) dans le chunk {}",
                    result.repaired_blocks.len(),
                    chunk_index
                );
            }
            if !result.corrupt_blocks.is_empty() {
                // Irréparable : on continue avec les bytes bruts, l'AEAD et
                // le MAC global trancheront.
                eprintln!(
                    "[RS] {} bloc(s) irréparable(s) dans le chunk {}",
                    result.corrupt_blocks.len(),
                    chunk_index
                );
            }
            result.data[..ct_len].to_vec()
        } else {
            data
        };

        // ── Mise à jour MAC ──────────────────────────────────────────────────
        // Sur le ciphertext *pré-RS* (identique à l'encryption) : une
        // corruption disque réparée par RS n'invalide pas le MAC.
        mac_hasher.update(&len_buf);
        mac_hasher.update(&ciphertext);

        // ── Déchiffrement AEAD ───────────────────────────────────────────────
        let plaintext = if header.flags.contains(Flags::PARANOID) {
            cipher::paranoid_decrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                &subkeys.aes_key,
                &aes_nonce,
                chunk_index,
                &ciphertext,
            )
            .with_context(|| format!("Déchiffrement paranoïaque échoué (chunk {})", chunk_index))?
        } else {
            cipher::xchacha_decrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                chunk_index,
                &ciphertext,
            )
            .with_context(|| format!("Déchiffrement XChaCha20 échoué (chunk {})", chunk_index))?
        };

        writer.write_all(&plaintext)?;

        // Nonces en lockstep avec l'encryption
        cipher::increment_nonce(&mut xchacha_nonce);
        cipher::increment_nonce(&mut aes_nonce);
        chunk_index += 1;

        if let Some(pb) = progress {
            pb.set_position(bytes_consumed);
        }
    }

    writer.flush()?;

    // ── Vérification du MAC global ───────────────────────────────────────────
    let mut stored_tag = [0u8; 32];
    reader.read_exact(&mut stored_tag).context("Lecture du tag d'authentification")?;

    let computed_tag = mac_hasher.finalize();
    if !constant_eq(computed_tag.as_bytes(), &stored_tag) {
        anyhow::bail!(
            "Tag d'authentification invalide : le fichier est corrompu ou a été altéré"
        );
    }

    Ok(())
}

// ─── Décompression ───────────────────────────────────────────────────────────

fn decompress_file(input: &Path, output: &Path) -> Result<()> {
    let in_file = File::open(input).with_context(|| format!("{}", input.display()))?;
    let out_file = File::create(output).with_context(|| format!("{}", output.display()))?;
    let mut decoder = flate2::read::GzDecoder::new(in_file);
    let mut writer = BufWriter::new(out_file);
    std::io::copy(&mut decoder, &mut writer)?;
    writer.flush()?;
    Ok(())
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Déplace `from` vers `to` (fallback copie+suppression pour les montages croisés).
fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::rename(from, to).or_else(|_| {
        fs::copy(from, to)?;
        fs::remove_file(from)
    })
}

/// Comparaison en temps constant pour éviter les timing attacks sur les hashes.
///
/// Délègue à `subtle::ConstantTimeEq`, qui garantit l'absence de court-circuit
/// même après optimisation du compilateur (contrairement à un `fold` maison).
fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

fn temp_output_path(output: &Path) -> PathBuf {
    output.with_extension(format!(
        "{}.decrypt.tmp",
        output.extension().and_then(|e| e.to_str()).unwrap_or("")
    ))
}

// ─── Guard de nettoyage ───────────────────────────────────────────────────────

struct TempGuard {
    path: PathBuf,
    committed: bool,
}

impl TempGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, committed: false }
    }
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::encrypt::{EncryptConfig, encrypt};
    use crate::format::header::Flags;
    use crate::crypto::kdf::KdfParams;
    use tempfile::TempDir;

    const FAST_PARAMS: KdfParams = KdfParams { memory_kib: 64, iterations: 2, parallelism: 1 };
    const PASSWORD: &[u8] = b"super_secret_password";

    /// Retourne un EncryptConfig minimal avec des paramètres de test rapides.
    fn enc_cfg(flags: Flags) -> EncryptConfig {
        EncryptConfig {
            password: Zeroizing::new(PASSWORD.to_vec()),
            flags,
            kdf_params: FAST_PARAMS,
            ..Default::default()
        }
    }

    fn dec_cfg() -> DecryptConfig {
        DecryptConfig {
            password: Zeroizing::new(PASSWORD.to_vec()),
            keyfiles: vec![],
            keyfile_ordered: false,
        }
    }

    /// Chiffre `data`, déchiffre, retourne le plaintext récupéré.
    fn roundtrip(data: &[u8], flags: Flags) -> Vec<u8> {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let encrypted = tmp.path().join("enc.crypt");
        let decrypted = tmp.path().join("dec");

        fs::write(&input, data).unwrap();
        encrypt(&input, &encrypted, &enc_cfg(flags), None).unwrap();
        decrypt(&encrypted, &decrypted, &dec_cfg(), None).unwrap();
        fs::read(&decrypted).unwrap()
    }

    // ── Roundtrips ────────────────────────────────────────────────────────────

    #[test]
    fn roundtrip_standard() {
        let data = b"Hello, cryptfile! Roundtrip test.";
        assert_eq!(roundtrip(data, Flags::empty()), data);
    }

    #[test]
    fn roundtrip_empty_file() {
        assert_eq!(roundtrip(b"", Flags::empty()), b"");
    }

    #[test]
    fn roundtrip_large_data() {
        // 3 MiB = 3 chunks complets.
        let data: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        assert_eq!(roundtrip(&data, Flags::empty()), data);
    }

    #[test]
    fn roundtrip_paranoid_mode() {
        let data = b"Paranoid encryption test.";
        assert_eq!(roundtrip(data, Flags::PARANOID), data);
    }

    #[test]
    fn roundtrip_reed_solomon() {
        let data = b"Reed-Solomon enabled.";
        assert_eq!(roundtrip(data, Flags::REED_SOLOMON), data);
    }

    #[test]
    fn roundtrip_compressed() {
        let data = vec![b'Z'; 50_000]; // Très compressible.
        assert_eq!(roundtrip(&data, Flags::COMPRESSED), data);
    }

    #[test]
    fn roundtrip_paranoid_and_rs() {
        let data = b"All flags test.";
        assert_eq!(roundtrip(data, Flags::PARANOID | Flags::REED_SOLOMON), data);
    }

    // ── Dossiers (archive tar) ────────────────────────────────────────────────

    fn make_sample_dir(root: &Path) -> PathBuf {
        let src = root.join("dossier");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"fichier A").unwrap();
        fs::write(src.join("sub").join("b.bin"), vec![7u8; 4096]).unwrap();
        src
    }

    #[test]
    fn roundtrip_directory_archive() {
        let tmp = TempDir::new().unwrap();
        let src = make_sample_dir(tmp.path());
        let enc = tmp.path().join("dossier.crypt");
        let out = tmp.path().join("restaure");

        crate::pipeline::encrypt::encrypt_dir(&src, &enc, &enc_cfg(Flags::empty()), None).unwrap();
        decrypt(&enc, &out, &dec_cfg(), None).unwrap();

        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"fichier A");
        assert_eq!(fs::read(out.join("sub").join("b.bin")).unwrap(), vec![7u8; 4096]);
    }

    #[test]
    fn roundtrip_directory_archive_compressed() {
        let tmp = TempDir::new().unwrap();
        let src = make_sample_dir(tmp.path());
        let enc = tmp.path().join("dossier.crypt");
        let out = tmp.path().join("restaure");

        crate::pipeline::encrypt::encrypt_dir(&src, &enc, &enc_cfg(Flags::COMPRESSED), None)
            .unwrap();
        decrypt(&enc, &out, &dec_cfg(), None).unwrap();

        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"fichier A");
        assert_eq!(fs::read(out.join("sub").join("b.bin")).unwrap(), vec![7u8; 4096]);
    }

    #[test]
    fn directory_archive_sets_archive_flag() {
        let tmp = TempDir::new().unwrap();
        let src = make_sample_dir(tmp.path());
        let enc = tmp.path().join("dossier.crypt");

        crate::pipeline::encrypt::encrypt_dir(&src, &enc, &enc_cfg(Flags::empty()), None).unwrap();

        let mut reader = BufReader::new(File::open(&enc).unwrap());
        let header = Header::read_from(&mut reader).unwrap();
        assert!(header.flags.contains(Flags::ARCHIVE));
    }

    // ── Reed-Solomon : réparation réelle de corruption ────────────────────────

    /// Taille de l'en-tête encodé d'un fichier .crypt existant.
    fn on_disk_header_len(path: &Path) -> usize {
        let bytes = fs::read(path).unwrap();
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        Header::read_from(&mut cur).unwrap().encoded_size()
    }

    #[test]
    fn rs_repairs_corrupted_chunk_transparently() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&input, &data).unwrap();
        encrypt(&input, &enc, &enc_cfg(Flags::REED_SOLOMON), None).unwrap();

        // Corrompre le champ ct_len RS-encodé (2 bytes sur 12) ET 4 bytes dans
        // un même bloc RS du ciphertext (capacité maximale par bloc).
        use crate::pipeline::encrypt::CT_LEN_RS_BYTES;
        let header_len = on_disk_header_len(&enc);
        let mut bytes = fs::read(&enc).unwrap();
        bytes[header_len] ^= 0xFF; // 1er byte du ct_len encodé
        bytes[header_len + 5] ^= 0x77; // parité du ct_len
        for offset in [500, 510, 520, 530] {
            bytes[header_len + CT_LEN_RS_BYTES + offset] ^= 0xFF;
        }
        fs::write(&enc, bytes).unwrap();

        // La parité RS répare ; AEAD et MAC global passent sur les bytes réparés.
        decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), data);
    }

    #[test]
    fn header_corruption_repaired_transparently() {
        // L'en-tête est TOUJOURS RS-encodé, même sans le flag REED_SOLOMON.
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"donnees protegees par RS d'en-tete").unwrap();
        encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

        let mut bytes = fs::read(&enc).unwrap();
        bytes[40] ^= 0xFF; // 1 byte dans le premier bloc d'en-tête.
        fs::write(&enc, bytes).unwrap();

        decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), b"donnees protegees par RS d'en-tete");
    }

    // ── Padding de taille ─────────────────────────────────────────────────────

    #[test]
    fn roundtrip_padded() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        let data = b"contenu dont la taille doit rester secrete";
        fs::write(&input, data).unwrap();
        let mut cfg = enc_cfg(Flags::PADDED);
        cfg.flags = Flags::PADDED;
        encrypt(&input, &enc, &cfg, None).unwrap();
        decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), data);
    }

    #[test]
    fn roundtrip_padded_with_all_options() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&input, &data).unwrap();
        let cfg = enc_cfg(Flags::PADDED | Flags::REED_SOLOMON | Flags::COMPRESSED | Flags::PARANOID);
        encrypt(&input, &enc, &cfg, None).unwrap();
        decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), data);
    }

    #[test]
    fn padded_tampered_trailer_rejected() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"donnees").unwrap();
        encrypt(&input, &enc, &enc_cfg(Flags::PADDED), None).unwrap();

        // Fausser le trailer de padding → décalage de la section chunks → échec.
        let mut bytes = fs::read(&enc).unwrap();
        let n = bytes.len();
        bytes[n - 1] ^= 0xFF;
        fs::write(&enc, bytes).unwrap();
        assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());
        assert!(!dec.exists());
    }

    // ── Déni plausible ────────────────────────────────────────────────────────

    #[test]
    fn roundtrip_deniable() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.bin");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"contenu secret deniable").unwrap();
        let mut cfg = enc_cfg(Flags::empty());
        cfg.deniable = true;
        encrypt(&input, &enc, &cfg, None).unwrap();

        // Aucun magic : le fichier doit être indiscernable d'octets aléatoires.
        let bytes = fs::read(&enc).unwrap();
        assert_ne!(&bytes[..MAGIC.len()], &MAGIC[..]);

        // Détection automatique de l'enveloppe au déchiffrement.
        decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), b"contenu secret deniable");
    }

    #[test]
    fn deniable_wrong_password_rejected() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.bin");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"secret").unwrap();
        let mut cfg = enc_cfg(Flags::empty());
        cfg.deniable = true;
        encrypt(&input, &enc, &cfg, None).unwrap();

        let bad_cfg = DecryptConfig {
            password: Zeroizing::new(b"mauvais_mot_de_passe".to_vec()),
            keyfiles: vec![],
            keyfile_ordered: false,
        };
        assert!(decrypt(&enc, &dec, &bad_cfg, None).is_err());
        assert!(!dec.exists());
    }

    // ── Gestion d'erreurs ─────────────────────────────────────────────────────

    #[test]
    fn wrong_password_detected_fast() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"secret data").unwrap();
        encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

        let bad_cfg = DecryptConfig {
            password: Zeroizing::new(b"wrong_password".to_vec()),
            keyfiles: vec![],
            keyfile_ordered: false,
        };
        let err = decrypt(&enc, &dec, &bad_cfg, None).unwrap_err();
        assert!(err.to_string().contains("Mot de passe incorrect"));
        // Le fichier de sortie ne doit pas exister.
        assert!(!dec.exists());
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"data to protect").unwrap();
        encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

        // Modifier un byte du ciphertext (après l'en-tête RS-encodé — une
        // corruption dans l'en-tête serait réparée par la parité RS).
        let header_len = on_disk_header_len(&enc);
        let mut bytes = fs::read(&enc).unwrap();
        bytes[header_len + 4 + 2] ^= 0xFF;
        fs::write(&enc, bytes).unwrap();

        assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());
        assert!(!dec.exists());
    }

    #[test]
    fn truncated_file_rejected() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"data to protect from truncation").unwrap();
        encrypt(&input, &enc, &enc_cfg(Flags::empty()), None).unwrap();

        // Tronquer le fichier (retirer le tag + quelques chunks).
        let mut bytes = fs::read(&enc).unwrap();
        bytes.truncate(bytes.len() - 10);
        fs::write(&enc, bytes).unwrap();

        assert!(decrypt(&enc, &dec, &dec_cfg(), None).is_err());
        assert!(!dec.exists());
    }

    #[test]
    fn forged_header_with_valid_checksum_rejected() {
        // Un attaquant actif peut altérer l'en-tête ET recalculer son checksum
        // (BLAKE3 non clé). Le MAC global keyed doit détecter la falsification.
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"donnees a proteger").unwrap();
        let mut cfg = enc_cfg(Flags::empty());
        cfg.comment = "commentaire original".to_string();
        encrypt(&input, &enc, &cfg, None).unwrap();

        let bytes = fs::read(&enc).unwrap();
        let mut cur = std::io::Cursor::new(bytes.as_slice());
        let mut header = Header::read_from(&mut cur).unwrap();
        let original_encoded_len = header.encoded_size();
        header.comment = "commentaire falsifie".to_string();
        // to_bytes_encoded() recalcule checksum ET parité RS :
        // l'en-tête forgé est "valide" pris isolément.
        let mut forged = header.to_bytes_encoded().unwrap();
        forged.extend_from_slice(&bytes[original_encoded_len..]);
        fs::write(&enc, forged).unwrap();

        let err = decrypt(&enc, &dec, &dec_cfg(), None).unwrap_err();
        assert!(
            format!("{err:#}").contains("authentification"),
            "erreur inattendue : {err:#}"
        );
        assert!(!dec.exists());
    }

    #[test]
    fn comment_preserved_after_decrypt() {
        let tmp = TempDir::new().unwrap();
        let input = tmp.path().join("plain");
        let enc = tmp.path().join("enc.crypt");
        let dec = tmp.path().join("dec");

        fs::write(&input, b"data").unwrap();
        let mut cfg = enc_cfg(Flags::empty());
        cfg.comment = "Commentaire de test 🔒".to_string();
        encrypt(&input, &enc, &cfg, None).unwrap();

        // Le commentaire est accessible dès la lecture de l'en-tête.
        let enc_file = File::open(&enc).unwrap();
        let mut reader = BufReader::new(enc_file);
        let header = Header::read_from(&mut reader).unwrap();
        assert_eq!(header.comment, "Commentaire de test 🔒");

        decrypt(&enc, &dec, &dec_cfg(), None).unwrap();
        assert_eq!(fs::read(&dec).unwrap(), b"data");
    }
}
