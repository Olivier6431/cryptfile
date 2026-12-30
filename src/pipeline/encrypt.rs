//! Pipeline de chiffrement en streaming.
//!
//! ## Format du fichier produit
//!
//! ```text
//! ┌─────────────────────────────────────────────────────┐
//! │  Header  (variable, voir format::header)            │
//! ├─────────────────────────────────────────────────────┤
//! │  Pour chaque chunk de plaintext (≤ 1 MiB) :        │
//! │    [ct_len : u32 LE]                                │
//! │      brut (4 bytes)      si Reed-Solomon désactivé  │
//! │      RS-encodé (12 bytes) si Reed-Solomon activé    │
//! │    [N bytes : ciphertext]                           │
//! │      N = ct_len         si Reed-Solomon désactivé   │
//! │      N = ⌈ct_len/128⌉×136  si Reed-Solomon activé  │
//! ├─────────────────────────────────────────────────────┤
//! │  AUTH_TAG  (32 bytes, BLAKE3 keyed sur tous chunks) │
//! └─────────────────────────────────────────────────────┘
//! ```
//!
//! L'en-tête est toujours RS-encodé sur le disque (réparation de corruption).
//! Le MAC global couvre `header_brut || (ct_len || ciphertext_pré-RS)…`,
//! protégeant contre la troncature, l'injection de chunks et toute altération
//! de l'en-tête (flags, commentaire, paramètres KDF) — l'en-tête seul n'a
//! qu'un checksum non clé, insuffisant face à un attaquant actif. Le MAC
//! portant sur les bytes *pré-RS*, une corruption réparée par la parité RS
//! reste transparente.
//!
//! En mode déniable, l'ensemble est enveloppé dans un flux XChaCha20
//! (voir `crypto::envelope`) : sortie indiscernable d'octets aléatoires.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{cipher, envelope, keyfile, kdf};
use crate::crypto::kdf::KdfParams;
use crate::format::ecc;
use crate::format::header::{Flags, Header};
use crate::pipeline::archive;

/// Taille d'un chunk de plaintext avant chiffrement.
pub const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB

/// Taille du champ `ct_len` RS-encodé (4 bytes + 8 de parité).
pub const CT_LEN_RS_BYTES: usize = 4 + ecc::PARITY_BYTES;

const GZIP_LEVEL: flate2::Compression = flate2::Compression::new(6);

// ─── Config publique ─────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct EncryptConfig {
    /// Mot de passe, zéroïsé automatiquement à la libération.
    pub password: Zeroizing<Vec<u8>>,
    /// Chemins des keyfiles à mixer dans la clé maître.
    pub keyfiles: Vec<PathBuf>,
    /// Si `true`, l'ordre des keyfiles est significatif pour le hash.
    pub keyfile_ordered: bool,
    pub flags: Flags,
    pub kdf_params: KdfParams,
    /// Commentaire en clair stocké dans l'en-tête (peut être vide).
    pub comment: String,
    /// Déni plausible : enveloppe le fichier entier (en-tête compris) dans un
    /// flux XChaCha20 → sortie indiscernable d'octets aléatoires.
    pub deniable: bool,
}

impl Default for EncryptConfig {
    fn default() -> Self {
        Self {
            password: Zeroizing::new(Vec::new()),
            keyfiles: Vec::new(),
            keyfile_ordered: false,
            flags: Flags::empty(),
            kdf_params: KdfParams::standard(),
            comment: String::new(),
            deniable: false,
        }
    }
}

// ─── Point d'entrée public ────────────────────────────────────────────────────

/// Chiffre le fichier `input` vers `output`.
///
/// `progress` est une barre indicatif optionnelle ; si fournie, elle est mise
/// à jour avec les bytes de plaintext traités.
pub fn encrypt(
    input: &Path,
    output: &Path,
    config: &EncryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let input_size = fs::metadata(input)
        .with_context(|| format!("Impossible d'accéder à : {}", input.display()))?
        .len();
    let file = File::open(input).with_context(|| format!("Ouverture de : {}", input.display()))?;
    let mut reader = BufReader::new(file);

    encrypt_stream(&mut reader, output, config, progress)?;

    if let Some(pb) = progress {
        pb.set_position(input_size);
    }
    Ok(())
}

/// Archive le dossier `dir` en tar **streamé** et chiffre l'archive vers `output`.
///
/// Le tar est produit dans un pipe mémoire par un thread dédié : aucune archive
/// intermédiaire en clair n'est jamais écrite sur le disque. Le flag
/// [`Flags::ARCHIVE`] est ajouté automatiquement pour que le déchiffrement
/// sache extraire l'arborescence.
pub fn encrypt_dir(
    dir: &Path,
    output: &Path,
    config: &EncryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let mut config = config.clone();
    config.flags |= Flags::ARCHIVE;

    let (pipe_reader, pipe_writer) = std::io::pipe().context("Création du pipe tar")?;
    let dir_owned = dir.to_path_buf();
    let tar_thread = std::thread::spawn(move || archive::dir_to_tar(&dir_owned, pipe_writer));

    let mut reader = BufReader::new(pipe_reader);
    let enc_result = encrypt_stream(&mut reader, output, &config, progress);
    // Fermer le côté lecture avant le join : si le chiffrement a échoué,
    // le thread tar reçoit un broken pipe au lieu de bloquer indéfiniment.
    drop(reader);

    let tar_result = tar_thread
        .join()
        .map_err(|_| anyhow::anyhow!("Panic du thread d'archivage tar"))?;

    match (enc_result, tar_result) {
        (Ok(()), Ok(())) => Ok(()),
        (enc, tar) => {
            // Une erreur tar peut laisser un output "valide" mais tronqué
            // (EOF prématuré du pipe) : on le supprime dans tous les cas.
            let _ = fs::remove_file(output);
            tar.with_context(|| format!("Archivage tar de : {}", dir.display()))?;
            enc
        }
    }
}

/// Chiffre un flux arbitraire vers `output`.
///
/// La barre de progression suit les bytes lus depuis `reader` (avant
/// compression éventuelle).
pub fn encrypt_stream<R: Read>(
    reader: &mut R,
    output: &Path,
    config: &EncryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    // Padding et déni plausible sont incompatibles : le padding s'appuie sur
    // un trailer en clair en fin de fichier, ce qui trahirait l'enveloppe
    // censée être indiscernable d'octets aléatoires.
    if config.deniable && config.flags.contains(Flags::PADDED) {
        anyhow::bail!("--pad et --deniable sont incompatibles");
    }

    // ── 1. Matériel aléatoire ────────────────────────────────────────────────
    let mut argon2_salt = [0u8; 32];
    let mut hkdf_salt = [0u8; 32];
    let mut xchacha_nonce = [0u8; 24];
    let mut aes_nonce = [0u8; 12];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut argon2_salt);
    rng.fill_bytes(&mut hkdf_salt);
    rng.fill_bytes(&mut xchacha_nonce);
    rng.fill_bytes(&mut aes_nonce);

    // ── 2. Dérivation de clé ─────────────────────────────────────────────────
    config.kdf_params.validate().context("Paramètres KDF invalides")?;
    let mut master_key =
        kdf::derive_master_key(&config.password, &argon2_salt, &config.kdf_params)
            .context("Dérivation Argon2id échouée")?;

    // ── 3. Keyfiles ──────────────────────────────────────────────────────────
    let keyfile_hash = if config.flags.contains(Flags::KEYFILE) && !config.keyfiles.is_empty() {
        let kf_key = if config.keyfile_ordered {
            keyfile::hash_keyfiles_ordered(&config.keyfiles)?
        } else {
            keyfile::hash_keyfiles_unordered(&config.keyfiles)?
        };
        // Vérification liée à la clé maître pré-mix : le hash stocké dans
        // l'en-tête n'offre aucun oracle hors-ligne sur les keyfiles.
        let verif = keyfile::keyfile_verification_hash(&master_key.0, &kf_key);
        keyfile::mix_into_master(&mut master_key.0, &kf_key);
        verif
    } else {
        [0u8; 32]
    };

    // ── 4. Hash de vérification + sous-clés ─────────────────────────────────
    let key_hash = kdf::password_verification_hash(&master_key);
    let subkeys = kdf::derive_subkeys(&master_key, &hkdf_salt)
        .context("Dérivation HKDF échouée")?;
    master_key.0.zeroize();

    // ── 5. Header ────────────────────────────────────────────────────────────
    let header = Header::new(
        config.flags,
        config.comment.clone(),
        &config.kdf_params,
        argon2_salt,
        hkdf_salt,
        xchacha_nonce,
        aes_nonce,
        key_hash,
        keyfile_hash,
    )?;

    // ── 6. Écriture (enveloppe déniable optionnelle, compression streamée) ──
    // Le guard supprime `output` si une erreur survient.
    let guard = CleanupGuard::new(vec![output.to_path_buf()]);

    let result = write_output(
        reader,
        output,
        config,
        &header,
        &subkeys,
        xchacha_nonce,
        aes_nonce,
        progress,
    );

    match result {
        Ok(()) => {
            guard.commit();
            Ok(())
        }
        Err(e) => Err(e), // guard::drop() supprime output
    }
}

/// Crée le fichier de sortie, en l'enveloppant dans le flux XChaCha20 de
/// déni plausible si demandé, puis lance le chiffrement.
fn write_output<R: Read>(
    reader: &mut R,
    output: &Path,
    config: &EncryptConfig,
    header: &Header,
    subkeys: &kdf::SubKeys,
    xchacha_nonce: [u8; 24],
    aes_nonce: [u8; 12],
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let mut file =
        File::create(output).with_context(|| format!("Création de : {}", output.display()))?;

    if config.deniable {
        // Sel + nonce bruts en tête : indiscernables d'octets aléatoires.
        let mut salt = [0u8; envelope::SALT_LEN];
        let mut env_nonce = [0u8; envelope::NONCE_LEN];
        let mut rng = rand::rngs::OsRng;
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut env_nonce);
        file.write_all(&salt).context("Écriture du sel d'enveloppe")?;
        file.write_all(&env_nonce).context("Écriture du nonce d'enveloppe")?;

        let cipher = envelope::envelope_cipher(&config.password, &salt, &env_nonce)?;
        let mut writer = BufWriter::new(envelope::CipherWriter::new(file, cipher));
        encrypt_source(reader, &mut writer, config, header, subkeys, xchacha_nonce, aes_nonce, progress)?;
        writer.flush().context("Flush du flux chiffré")?;
        // fsync via le chemin (le File est enfoui dans CipherWriter).
        drop(writer);
        crate::util::fsync_path(output).context("fsync du fichier de sortie")?;
        Ok(())
    } else {
        let mut writer = BufWriter::new(file);
        encrypt_source(reader, &mut writer, config, header, subkeys, xchacha_nonce, aes_nonce, progress)?;
        writer.flush().context("Flush du flux chiffré")?;
        let mut file = writer
            .into_inner()
            .map_err(|e| anyhow::anyhow!("Récupération du fichier de sortie : {e}"))?;

        // Padding de taille (Padmé) : octets aléatoires après le tag, suivis
        // d'un trailer de 8 octets donnant la taille de la zone de padding.
        if config.flags.contains(Flags::PADDED) {
            append_padding(&mut file).context("Écriture du padding de taille")?;
        }

        file.sync_all().context("fsync du fichier de sortie")?; // F1 : durabilité
        Ok(())
    }
}

/// Longueur cible Padmé pour une taille `l` : borne supérieure dont la
/// représentation binaire a au plus `⌊log2(⌊log2 l⌋)⌋+1` bits de poids faible
/// non nuls, limitant la fuite de taille à ~12 % tout en produisant un petit
/// nombre de tailles de fichier distinctes possibles.
fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64; // ⌊log2 l⌋
    if e < 2 {
        return l;
    }
    let s = (63 - e.leading_zeros() as u64) + 1; // ⌊log2 e⌋ + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (l + mask) & !mask
}

/// Ajoute un padding aléatoire pour porter la taille du fichier à `padme()`,
/// suivi d'un trailer de 8 octets (u64 LE) indiquant la taille totale de la
/// zone de padding (padding aléatoire + trailer). Le trailer permet au
/// déchiffrement de retrouver la fin de la section authentifiée.
fn append_padding(file: &mut File) -> Result<()> {
    use std::io::{Seek, SeekFrom};

    let current = file.seek(SeekFrom::End(0))?;
    // Cible calculée sur `current + 8` : garantit ≥ 8 octets de marge pour le
    // trailer et un padding non trivial même si `current` est déjà un palier.
    let total_pad = padme(current + 8) - current; // ≥ 8
    let rand_len = total_pad - 8;

    let mut rng = rand::rngs::OsRng;
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = rand_len;
    while remaining > 0 {
        let n = (remaining as usize).min(buf.len());
        rng.fill_bytes(&mut buf[..n]);
        file.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    file.write_all(&total_pad.to_le_bytes())?;
    Ok(())
}

/// Branche la compression streamée éventuelle puis chiffre le flux.
fn encrypt_source<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: &EncryptConfig,
    header: &Header,
    subkeys: &kdf::SubKeys,
    xchacha_nonce: [u8; 24],
    aes_nonce: [u8; 12],
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let progress_reader = ProgressReader::new(&mut *reader, progress.cloned());

    if config.flags.contains(Flags::COMPRESSED) {
        let mut compressed = flate2::read::GzEncoder::new(progress_reader, GZIP_LEVEL);
        encrypt_inner(&mut compressed, writer, header, subkeys, xchacha_nonce, aes_nonce)
    } else {
        let mut progress_reader = progress_reader;
        encrypt_inner(&mut progress_reader, writer, header, subkeys, xchacha_nonce, aes_nonce)
    }
}

// ─── Implémentation interne ───────────────────────────────────────────────────

fn encrypt_inner(
    reader: &mut impl Read,
    writer: &mut impl Write,
    header: &Header,
    subkeys: &kdf::SubKeys,
    mut xchacha_nonce: [u8; 24],
    mut aes_nonce: [u8; 12],
) -> Result<()> {
    // En-tête : RS-encodé sur le disque, mais le MAC couvre les bytes *bruts*
    // (une réparation RS au déchiffrement ne doit pas invalider le MAC).
    let header_bytes = header.to_bytes()?;
    writer
        .write_all(&header.to_bytes_encoded()?)
        .context("Écriture de l'en-tête")?;

    // MAC global : couvre l'en-tête brut puis `[ct_len || ciphertext]` (pré-RS)
    // pour chaque chunk. Sans lui, un attaquant pourrait altérer flags,
    // commentaire ou params KDF en recalculant le checksum (non clé) du header.
    let mut mac_hasher = blake3::Hasher::new_keyed(&subkeys.mac_key);
    mac_hasher.update(&header_bytes);

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut chunk_index = 0u64;

    loop {
        let n = read_full(reader, &mut buf)?;
        if n == 0 {
            break;
        }
        let plaintext = &buf[..n];

        // Chiffrement AEAD (standard ou cascade paranoïaque)
        let ciphertext = if header.flags.contains(Flags::PARANOID) {
            cipher::paranoid_encrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                &subkeys.aes_key,
                &aes_nonce,
                chunk_index,
                plaintext,
            )?
        } else {
            cipher::xchacha_encrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                chunk_index,
                plaintext,
            )?
        };

        // Longueur du ciphertext original (avant RS, utile au décodage)
        let ct_len_bytes = (ciphertext.len() as u32).to_le_bytes();

        // MAC sur `ct_len` et ciphertext *pré-RS* : une corruption disque
        // réparée par la parité RS reste ainsi transparente pour le MAC global.
        mac_hasher.update(&ct_len_bytes);
        mac_hasher.update(&ciphertext);

        // Reed-Solomon optionnel : couvre le ciphertext ET le champ ct_len
        // (déplace `ciphertext`, aucune copie sinon).
        if header.flags.contains(Flags::REED_SOLOMON) {
            writer.write_all(&ecc::encode_short(&ct_len_bytes))?;
            writer.write_all(&ecc::encode_slice(&ciphertext))?;
        } else {
            writer.write_all(&ct_len_bytes)?;
            writer.write_all(&ciphertext)?;
        }

        // Nonces incrémentaux pour éviter toute réutilisation entre chunks
        cipher::increment_nonce(&mut xchacha_nonce);
        cipher::increment_nonce(&mut aes_nonce);
        chunk_index += 1;
    }

    // Tag d'authentification global (32 bytes)
    let auth_tag = mac_hasher.finalize();
    writer
        .write_all(auth_tag.as_bytes())
        .context("Écriture du tag d'authentification")?;
    writer.flush()?;

    Ok(())
}

// ─── Progression ─────────────────────────────────────────────────────────────

/// Reader qui reporte les bytes de plaintext lus sur une barre de progression.
///
/// Placé sous le `GzEncoder` éventuel : la barre suit toujours la position dans
/// le fichier source, que la compression soit active ou non.
struct ProgressReader<R> {
    inner: R,
    pb: Option<ProgressBar>,
    pos: u64,
}

impl<R> ProgressReader<R> {
    fn new(inner: R, pb: Option<ProgressBar>) -> Self {
        Self { inner, pb, pos: 0 }
    }
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        if let Some(pb) = &self.pb {
            pb.set_position(self.pos);
        }
        Ok(n)
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Remplit `buf` en effectuant autant de `read()` que nécessaire.
/// Retourne 0 uniquement si le lecteur est en fin de stream.
///
/// Réessaie sur `ErrorKind::Interrupted` (signal reçu pendant l'appel),
/// conformément à la convention POSIX — sinon un signal bénin ferait échouer
/// tout le chiffrement.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(total)
}

// ─── Guard de nettoyage ───────────────────────────────────────────────────────

/// Supprime les fichiers trackés à la libération, sauf si `commit()` a été appelé.
struct CleanupGuard {
    paths: Vec<PathBuf>,
    committed: bool,
}

impl CleanupGuard {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths, committed: false }
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if !self.committed {
            for p in &self.paths {
                if !p.as_os_str().is_empty() {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fast_config(content: &[u8], tmp: &TempDir) -> (PathBuf, PathBuf, EncryptConfig) {
        let input = tmp.path().join("plain.bin");
        let output = tmp.path().join("encrypted.crypt");
        fs::write(&input, content).unwrap();
        let cfg = EncryptConfig {
            password: Zeroizing::new(b"password_test".to_vec()),
            kdf_params: KdfParams { memory_kib: 64, iterations: 2, parallelism: 1 },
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
    fn padme_is_monotonic_and_not_smaller() {
        let mut prev = 0u64;
        for l in [0u64, 1, 2, 100, 1000, 1024, 1_048_576, 1_500_000, 9_999_999] {
            let p = padme(l);
            assert!(p >= l, "padme({l}) = {p} < {l}");
            assert!(p >= prev || l < prev); // croît globalement
            prev = p;
        }
    }

    #[test]
    fn padme_rounds_to_bucket() {
        // padme ne réduit jamais et reste dans une marge raisonnable (~12 %).
        let l = 1_000_000u64;
        let p = padme(l);
        assert!(p >= l && p <= l + l / 8);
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
}
