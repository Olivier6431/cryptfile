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

mod chunks;
mod deniable;

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{kdf, keyfile};
use crate::format::header::{Flags, Header, MAGIC};
use crate::pipeline::archive;
use crate::pipeline::output::{self, PendingOutput};

use chunks::decrypt_chunks;

// ─── Config publique ─────────────────────────────────────────────────────────

#[derive(Default)]
pub struct DecryptConfig {
    /// Mot de passe, zéroïsé automatiquement à la libération.
    pub password: Zeroizing<Vec<u8>>,
    pub keyfiles: Vec<PathBuf>,
    pub keyfile_ordered: bool,
    /// Remplace une sortie existante au lieu de la refuser.
    pub overwrite: bool,
}

// ─── Point d'entrée public ────────────────────────────────────────────────────

/// Déchiffre `input` vers `output`.
///
/// Détecte automatiquement le format : magic cryptfile en clair → fichier
/// normal ; sinon, tentative d'ouverture comme enveloppe déniable
/// (sel + nonce bruts puis flux XChaCha20, voir `crypto::envelope`).
///
/// Écrit le résultat dans un fichier temporaire voisin de `output`,
/// vérifie le MAC global, puis déplace/décompresse/extrait vers `output`.
/// En cas d'erreur, le fichier temporaire est supprimé automatiquement.
pub fn decrypt(
    input: &Path,
    output: &Path,
    config: &DecryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    output::ensure_distinct(input, output)?;
    let input_file =
        File::open(input).with_context(|| format!("Impossible d'ouvrir : {}", input.display()))?;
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
        let mut file =
            File::open(input).with_context(|| format!("Réouverture de : {}", input.display()))?;
        let flags = {
            let mut hr = BufReader::new(&file);
            Header::read_from(&mut hr)
                .context("Lecture de l'en-tête")?
                .flags
        };

        let mut effective_size = input_size;
        if flags.contains(Flags::PADDED) {
            file.seek(SeekFrom::End(-8))
                .context("Seek du trailer de padding")?;
            let mut t = [0u8; 8];
            file.read_exact(&mut t)
                .context("Lecture du trailer de padding")?;
            let total_pad = u64::from_le_bytes(t);
            anyhow::ensure!(
                (8..=input_size).contains(&total_pad),
                "Trailer de padding invalide : fichier corrompu"
            );
            effective_size = input_size - total_pad;
        }

        file.seek(SeekFrom::Start(0))
            .context("Retour au début du fichier")?;
        let mut r = BufReader::new(file);
        decrypt_stream(&mut r, effective_size, output, config, progress)
    } else {
        // Pas de magic : peut-être une enveloppe déniable (indiscernable
        // d'octets aléatoires). On dérive la clé d'enveloppe et on tente.
        let mut source = prefix.as_slice().chain(reader);
        let (mut inner, inner_size) = deniable::open(&mut source, input_size, config)?;
        decrypt_stream(&mut inner, inner_size, output, config, progress)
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

    // Refuser une sortie existante avant la dérivation de clé, coûteuse.
    if header.flags.contains(Flags::ARCHIVE) {
        output::ensure_dir_available(output, config.overwrite)?;
    } else {
        output::ensure_available(output, config.overwrite)?;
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
    let subkeys =
        kdf::derive_subkeys(&master_key, &header.hkdf_salt).context("Dérivation HKDF échouée")?;
    master_key.0.zeroize();

    // ── 6. Déchiffrement dans un fichier temporaire ──────────────────────────
    let (temp, temp_file) = PendingOutput::create(output)?;

    let chunks_len = total_size - header_size - 32; // bytes total de la section chunks
    decrypt_chunks(reader, temp_file, chunks_len, &header, &subkeys, progress)
        .context("Déchiffrement échoué")?;

    // ── 7. Extraction / décompression / déplacement vers la destination ──────
    // Le MAC a déjà été vérifié. `temp` est supprimé en fin de fonction s'il
    // n'est pas devenu le fichier de sortie.
    if header.flags.contains(Flags::ARCHIVE) {
        // Le plaintext est une archive tar : `output` est le dossier d'extraction.
        let tar_file = File::open(temp.path()).context("Réouverture de l'archive déchiffrée")?;
        if header.flags.contains(Flags::COMPRESSED) {
            archive::untar(
                flate2::read::GzDecoder::new(BufReader::new(tar_file)),
                output,
            )
        } else {
            archive::untar(BufReader::new(tar_file), output)
        }
    } else if header.flags.contains(Flags::COMPRESSED) {
        let (plain, plain_file) = PendingOutput::create(output)?;
        decompress(temp.path(), plain_file).context("Décompression gzip échouée")?;
        plain.persist(output, config.overwrite)
    } else {
        crate::util::fsync_path(temp.path()).context("fsync du fichier déchiffré")?;
        temp.persist(output, config.overwrite)
    }
}

// ─── Décompression ───────────────────────────────────────────────────────────

fn decompress(input: &Path, out_file: File) -> Result<()> {
    let in_file = File::open(input).with_context(|| format!("{}", input.display()))?;
    let mut decoder = flate2::read::GzDecoder::new(in_file);
    let mut writer = BufWriter::new(out_file);
    std::io::copy(&mut decoder, &mut writer)?;
    writer.flush()?;
    writer
        .get_ref()
        .sync_all()
        .context("fsync du fichier décompressé")
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Comparaison en temps constant pour éviter les timing attacks sur les hashes.
///
/// Délègue à `subtle::ConstantTimeEq`, qui garantit l'absence de court-circuit
/// même après optimisation du compilateur (contrairement à un `fold` maison).
fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests;
