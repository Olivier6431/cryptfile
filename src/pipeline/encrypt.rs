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

mod chunks;
mod config;
mod padding;

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use rand::RngCore;
use zeroize::Zeroize;

use crate::crypto::{envelope, keyfile, kdf};
use crate::format::ecc;
use crate::format::header::{Flags, Header};
use crate::pipeline::archive;
use crate::pipeline::cleanup::CleanupGuard;

use chunks::encrypt_source;
use padding::append_padding;

pub use config::EncryptConfig;

/// Taille d'un chunk de plaintext avant chiffrement.
pub const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB

/// Taille du champ `ct_len` RS-encodé (4 bytes + 8 de parité).
pub const CT_LEN_RS_BYTES: usize = 4 + ecc::PARITY_BYTES;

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

#[cfg(test)]
mod tests;
