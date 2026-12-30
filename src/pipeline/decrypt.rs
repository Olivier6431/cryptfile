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

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{envelope, keyfile, kdf};
use crate::format::header::{Flags, Header, MAGIC};
use crate::pipeline::archive;

use chunks::decrypt_chunks;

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

#[cfg(test)]
mod tests;
