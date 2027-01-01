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

use crate::crypto::{envelope, kdf, keyfile};
use crate::format::ecc;
use crate::format::header::{Flags, Header};
use crate::pipeline::archive;
use crate::pipeline::output::{self, Contents, PendingOutput};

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
///
/// # Errors
///
/// Échoue si `config` est invalide, si `input` est illisible, si `output` existe déjà
/// ou ne peut pas être écrit, ou si l'opération est annulée.
pub fn encrypt(
    input: &Path,
    output: &Path,
    config: &EncryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    output::ensure_distinct(input, output)?;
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
///
/// # Errors
///
/// Mêmes cas que [`encrypt`], et si un élément de `dir` est illisible.
pub fn encrypt_dir(
    dir: &Path,
    output: &Path,
    config: &EncryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let mut config = config.clone();
    config.flags |= Flags::ARCHIVE;
    check_request(output, &config)?;

    let (pipe_reader, pipe_writer) = std::io::pipe().context("Création du pipe tar")?;
    let dir_owned = dir.to_path_buf();
    let tar_thread = std::thread::spawn(move || archive::dir_to_tar(&dir_owned, pipe_writer));

    let mut reader = BufReader::new(pipe_reader);
    let enc_result = encrypt_to_temp(&mut reader, output, &config, progress);
    // Fermer le côté lecture avant le join : si le chiffrement a échoué,
    // le thread tar reçoit un broken pipe au lieu de bloquer indéfiniment.
    drop(reader);

    let tar_result = tar_thread
        .join()
        .map_err(|_| anyhow::anyhow!("Panic du thread d'archivage tar"))?;

    // L'échec du chiffrement prime : il provoque aussi un broken pipe côté tar.
    let pending = enc_result?;
    // Une erreur tar donne une archive tronquée : `pending` est alors supprimé.
    tar_result.with_context(|| format!("Archivage tar de : {}", dir.display()))?;
    pending.persist(output, config.overwrite)
}

/// Chiffre un flux arbitraire vers `output`.
///
/// La barre de progression suit les bytes lus depuis `reader` (avant
/// compression éventuelle).
///
/// # Errors
///
/// Mêmes cas que [`encrypt`].
pub fn encrypt_stream<R: Read>(
    reader: &mut R,
    output: &Path,
    config: &EncryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    encrypt_to_temp(reader, output, config, progress)?.persist(output, config.overwrite)
}

/// Vérifie la demande avant tout calcul coûteux et toute écriture.
fn check_request(output: &Path, config: &EncryptConfig) -> Result<()> {
    anyhow::ensure!(
        !config.password.is_empty(),
        "Le mot de passe ne peut pas être vide"
    );
    config
        .kdf_params
        .validate()
        .context("Paramètres KDF invalides")?;
    if config.deniable {
        // Le format 2 ajoute le padding hors de l'enveloppe, avec un trailer en clair,
        // et Padmé donne des tailles reconnaissables : il trahirait l'enveloppe.
        anyhow::ensure!(
            !config.flags.contains(Flags::PADDED),
            "Le masquage de la taille et le déni plausible sont incompatibles"
        );
        envelope::ensure_covers(&config.kdf_params)?;
    }
    output::ensure_available(output, config.overwrite)
}

/// Chiffre vers un fichier temporaire complet et synchronisé, à valider ensuite.
fn encrypt_to_temp<R: Read>(
    reader: &mut R,
    output: &Path,
    config: &EncryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<PendingOutput> {
    check_request(output, config)?;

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
    let mut master_key = kdf::derive_master_key(&config.password, &argon2_salt, &config.kdf_params)
        .context("Dérivation Argon2id échouée")?;

    // ── 3. Keyfiles ──────────────────────────────────────────────────────────
    let mut keyfile_key = None;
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
        keyfile_key = Some(kf_key);
        verif
    } else {
        [0u8; 32]
    };

    // ── 4. Hash de vérification + sous-clés ─────────────────────────────────
    let key_hash = kdf::password_verification_hash(&master_key);
    let subkeys =
        kdf::derive_subkeys(&master_key, &hkdf_salt).context("Dérivation HKDF échouée")?;
    master_key.0.zeroize();

    // ── 5. Header ────────────────────────────────────────────────────────────
    let header = Header {
        flags: config.flags,
        comment: config.comment.clone(),
        argon2_mem_kib: config.kdf_params.memory_kib,
        argon2_iter: config.kdf_params.iterations,
        argon2_para: config.kdf_params.parallelism,
        argon2_salt,
        hkdf_salt,
        xchacha_nonce,
        aes_nonce,
        key_hash,
        keyfile_hash,
    };

    // ── 6. Enveloppe déniable optionnelle, liée elle aussi aux keyfiles ──────
    let envelope = if config.deniable {
        Some(envelope::seal(&config.password, keyfile_key.as_ref())?)
    } else {
        None
    };

    // ── 7. Écriture (compression streamée) ───────────────────────────────────
    // `pending` supprime le fichier temporaire si une erreur survient.
    let mut pending = PendingOutput::create(output, Contents::Encrypted)?;
    write_output(
        reader,
        pending.file()?,
        envelope,
        config,
        &header,
        &subkeys,
        progress,
    )?;
    pending.sync()?;
    // flate2 ignore l'erreur d'une lecture faite après la fin du flux.
    config.cancel.check()?;
    Ok(pending)
}

/// Écrit le flux chiffré dans `file`, à travers l'enveloppe déniable si demandée.
fn write_output<R: Read>(
    reader: &mut R,
    mut file: &File,
    envelope: Option<envelope::Sealed>,
    config: &EncryptConfig,
    header: &Header,
    subkeys: &kdf::SubKeys,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    if let Some(envelope::Sealed { prefix, cipher }) = envelope {
        // Sel + nonce bruts en tête : indiscernables d'octets aléatoires.
        file.write_all(&prefix)
            .context("Écriture du début d'enveloppe")?;
        let mut writer = BufWriter::new(envelope::CipherWriter::new(file, cipher));
        encrypt_source(reader, &mut writer, config, header, subkeys, progress)?;
        return writer.flush().context("Flush du flux chiffré");
    }

    let mut writer = BufWriter::new(&mut file);
    encrypt_source(reader, &mut writer, config, header, subkeys, progress)?;
    writer.flush().context("Flush du flux chiffré")?;
    drop(writer);

    // Padding de taille (Padmé) : octets aléatoires après le tag, suivis
    // d'un trailer de 8 octets donnant la taille de la zone de padding.
    if config.flags.contains(Flags::PADDED) {
        append_padding(file).context("Écriture du padding de taille")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
