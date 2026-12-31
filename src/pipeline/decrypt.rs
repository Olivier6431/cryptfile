//! Pipeline de déchiffrement en streaming.
//!
//! ## Stratégie de sécurité
//!
//! 1. **Détection rapide d'un mauvais mot de passe** via le hash de vérification
//!    stocké dans l'en-tête (évite un Argon2id coûteux inutile).
//! 2. **Vérification avant déchiffrement** : une première lecture contrôle le MAC
//!    global de tout le fichier. Rien n'est déchiffré ni écrit s'il est invalide.
//! 3. **Déchiffrement en mémoire** : une seconde lecture décompresse et extrait
//!    directement vers la sortie, sans copie intermédiaire en clair.
//! 4. **Tout est revérifié à la seconde lecture** (AEAD de chaque chunk, puis MAC
//!    global) : le fichier a pu changer entre les deux.

mod check;
pub(super) mod chunks;
mod deniable;
pub(super) mod input;
mod restore;

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::cost::CostPolicy;
use crate::crypto::{kdf, keyfile};
use crate::format::header::{Flags, Header};
use crate::pipeline::limits::{Budget, RestoreLimits};
use crate::pipeline::output;
use crate::util::{Cancel, to_u64};

pub use check::{Integrity, Unreadable, check_integrity};
use chunks::{PlainReader, Progress, authenticate_chunks};
use input::Input;
pub use input::{ensure_usual_cost, read_flags};

// ─── Config publique ─────────────────────────────────────────────────────────

/// Paramètres d'un déchiffrement.
#[derive(Default)]
pub struct DecryptConfig {
    /// Mot de passe, zéroïsé automatiquement à la libération.
    pub password: Zeroizing<Vec<u8>>,
    /// Keyfiles utilisés au chiffrement.
    pub keyfiles: Vec<PathBuf>,
    /// Sans effet : l'en-tête indique si l'ordre compte.
    pub keyfile_ordered: bool,
    /// Remplace une sortie existante au lieu de la refuser.
    pub overwrite: bool,
    /// Réglages Argon2id acceptés.
    pub cost: CostPolicy,
    /// Limites d'écriture de la sortie.
    pub limits: RestoreLimits,
    /// Permet d'arrêter l'opération.
    pub cancel: Cancel,
}

/// Taille du tag d'authentification global, en fin de fichier.
const AUTH_TAG_SIZE: u64 = 32;

// ─── Point d'entrée public ────────────────────────────────────────────────────

/// Déchiffre `input` vers `output`.
///
/// Détecte automatiquement le format : magic cryptfile en clair → fichier
/// normal ; sinon, tentative d'ouverture comme enveloppe déniable
/// (sel + nonce bruts puis flux XChaCha20, voir `crypto::envelope`).
///
/// Vérifie le MAC global de tout le fichier, puis le relit pour le déchiffrer
/// directement vers `output`. En cas d'erreur, la sortie incomplète est supprimée,
/// sauf si `output` est un dossier qui existait déjà.
///
/// Retourne le nombre de blocs réparés : s'il n'est pas nul, `input` est abîmé,
/// mais son contenu a été restitué sans perte.
///
/// # Errors
///
/// Échoue si le mot de passe ou un keyfile est faux, si `input` est altéré, illisible
/// ou trop coûteux à ouvrir, si `output` existe déjà ou ne peut pas être écrit, si
/// l'espace disque manque ou si l'opération est annulée.
///
/// Avec [`PublicationError`], `output` existe, ou existe peut-être : ne supprimez pas
/// `input`. Après une autre erreur, un nouvel `output` n'est pas publié.
///
/// [`PublicationError`]: output::PublicationError
pub fn decrypt(
    input: &Path,
    output: &Path,
    config: &DecryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<usize> {
    output::ensure_distinct(input, output)?;
    let mut input = Input::open(input, config)?;
    let size = input.size();
    let (header, chunks_len, repaired) = read_header(&mut input, size)?;
    let is_archive = header.flags.contains(Flags::ARCHIVE);
    let compressed = header.flags.contains(Flags::COMPRESSED);

    // Refuser une sortie existante avant la dérivation de clé, coûteuse.
    if is_archive {
        output::ensure_dir_available(output, config.overwrite)?;
    } else {
        output::ensure_available(output, config.overwrite)?;
    }

    // Sans compression, la taille finale est connue : inutile de commencer.
    let budget = Budget::new(output, &config.limits, &config.cancel);
    budget.ensure_room(least_output(&header, chunks_len))?;

    let subkeys = derive_subkeys(&header, config)?;

    let content = Encrypted {
        input: &mut input,
        header: &header,
        chunks_len,
        subkeys: &subkeys,
    };
    let progress = Progress {
        bar: progress,
        start: 0,
        cancel: Some(&config.cancel),
    };
    let (plain, repaired_chunks) = content.authenticate(progress)?;
    let restored = if is_archive {
        restore::restore_dir(plain, compressed, output, config.overwrite, budget)
    } else {
        restore::restore_file(plain, compressed, output, config.overwrite, budget)
    };
    let repaired = repaired.saturating_add(repaired_chunks);
    match restored {
        // Sinon, cet avertissement serait perdu avec le résultat.
        Err(e) if repaired > 0 => Err(e.context(format!(
            "Le fichier chiffré est abîmé, mais {repaired} bloc(s) ont pu être réparés"
        ))),
        result => result.map(|()| repaired),
    }
}

/// Fichier chiffré dont le mot de passe est accepté, pas encore authentifié.
struct Encrypted<'a> {
    input: &'a mut Input,
    header: &'a Header,
    chunks_len: u64,
    subkeys: &'a kdf::SubKeys,
}

impl<'a> Encrypted<'a> {
    /// Authentifie tout le fichier sans rien déchiffrer, puis revient au début.
    ///
    /// Retourne le contenu, à déchiffrer lors d'une seconde lecture, et le nombre de
    /// blocs réparés.
    fn authenticate(self, first: Progress<'a>) -> Result<(PlainReader<'a, &'a mut Input>, usize)> {
        let (input, header, chunks_len) = (self.input, self.header, self.chunks_len);
        let repaired = authenticate_chunks(&mut *input, chunks_len, header, self.subkeys, first)
            .context("Vérification échouée")?;

        input.restart()?;
        let size = input.size();
        let (reread, ..) = read_header(input, size)?;
        anyhow::ensure!(reread == *header, Changed);
        let second = Progress {
            start: chunks_len / 2,
            ..first
        };
        let plain = PlainReader::new(input, chunks_len, header, self.subkeys, second)?;
        Ok((plain, repaired))
    }
}

/// Le fichier a été modifié ou remplacé pendant l'opération.
#[derive(Debug)]
struct Changed;

impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Le fichier a changé pendant la lecture")
    }
}

impl std::error::Error for Changed {}

/// Taille minimale de la sortie, ou 0 si elle ne peut pas être prévue.
fn least_output(header: &Header, chunks_len: u64) -> u64 {
    // Compressé, ou archive : elle peut contenir des fichiers à trous.
    if header.flags.intersects(Flags::COMPRESSED | Flags::ARCHIVE) {
        return 0;
    }
    // Reed-Solomon ajoute 8 octets tous les 128 ; tags et longueurs sont négligés.
    (chunks_len / 136).saturating_mul(128)
}

/// Lit l'en-tête (RS-décodé et réparé si besoin) et retourne aussi la taille de
/// la section des blocs chiffrés et le nombre de blocs d'en-tête réparés.
pub(super) fn read_header<R: Read>(
    reader: &mut R,
    total_size: u64,
) -> Result<(Header, u64, usize)> {
    let (header, repaired) = Header::read_counting(reader).context("Lecture de l'en-tête")?;
    let chunks_len = total_size
        .checked_sub(to_u64(header.encoded_size()))
        .and_then(|rest| rest.checked_sub(AUTH_TAG_SIZE))
        .with_context(|| {
            format!("Fichier trop petit pour contenir des données chiffrées ({total_size} bytes)")
        })?;
    Ok((header, chunks_len, repaired))
}

/// Dérive les sous-clés depuis le mot de passe et les keyfiles, en les vérifiant.
pub(super) fn derive_subkeys(header: &Header, config: &DecryptConfig) -> Result<kdf::SubKeys> {
    // Bornes strictes sur les paramètres lus du header : un fichier forgé
    // pourrait sinon demander des Gio de mémoire Argon2id (déni de service).
    let kdf_params = header.kdf_params();
    kdf_params
        .validate()
        .context("Paramètres KDF de l'en-tête hors limites : fichier corrompu ou forgé")?;
    config.cost.check(&kdf_params, &header.argon2_salt)?;
    let mut master_key = kdf::derive_master_key(&config.password, &header.argon2_salt, &kdf_params)
        .context("Dérivation Argon2id échouée")?;

    // ── 1. Keyfiles ──────────────────────────────────────────────────────────
    if header.flags.contains(Flags::KEYFILE) {
        if config.keyfiles.is_empty() {
            anyhow::bail!("Ce fichier demande un fichier-clé, en plus du mot de passe");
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
            anyhow::bail!("Mot de passe ou fichier-clé incorrect");
        }
        keyfile::mix_into_master(&mut master_key.0, &kf_key);
    }

    // ── 2. Vérification rapide du mot de passe ───────────────────────────────
    let computed_key_hash = kdf::password_verification_hash(&master_key);
    if !constant_eq(&computed_key_hash, &header.key_hash) {
        anyhow::bail!("Mot de passe incorrect");
    }

    // ── 3. Sous-clés ─────────────────────────────────────────────────────────
    let subkeys =
        kdf::derive_subkeys(&master_key, &header.hkdf_salt).context("Dérivation HKDF échouée")?;
    master_key.0.zeroize();
    Ok(subkeys)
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
