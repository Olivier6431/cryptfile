//! Dérivation de clé : Argon2id + HKDF-SHA3-256.
//!
//! Flux :
//!
//! ```text
//! password + salt  →  Argon2id  →  MasterKey (32 bytes)
//! MasterKey + salt →  HKDF      →  SubKeys { chacha_key, aes_key, mac_key }
//! ```

use anyhow::Result;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::SimpleHkdf;
use sha3::Sha3_256;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::secret::{Secret, with_clean_stack};

// ─── Paramètres Argon2id ─────────────────────────────────────────────────────

/// Mode standard : rapide tout en restant résistant aux GPU.
pub const STD_MEMORY_KIB: u32 = 256 * 1024; // 256 MiB
/// Passes du mode standard.
pub const STD_ITERATIONS: u32 = 4;
/// Parallélisme du mode standard.
pub const STD_PARALLELISM: u32 = 4;

/// Mode paranoïaque : identique à Picocrypt (1 GiB, 8 passes).
pub const PAR_MEMORY_KIB: u32 = 1024 * 1024; // 1 GiB
/// Passes du mode paranoïaque.
pub const PAR_ITERATIONS: u32 = 8;
/// Parallélisme du mode paranoïaque.
pub const PAR_PARALLELISM: u32 = 8;

/// Bornes absolues des paramètres KDF. Au-delà du mode paranoïaque, un fichier
/// n'est ouvert que sur demande : voir [`crate::crypto::cost`].
///
/// Un en-tête forgé pourrait demander des Gio de mémoire ou des milliers de
/// passes Argon2id et provoquer un déni de service au déchiffrement. Les mêmes
/// bornes sont appliquées au chiffrement pour ne jamais produire un fichier
/// illisible.
pub const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024; // 4 GiB
/// Nombre maximal de passes accepté.
pub const MAX_ITERATIONS: u32 = 64;
/// Parallélisme maximal accepté.
pub const MAX_PARALLELISM: u32 = 64;

/// Réglages Argon2id, enregistrés en clair dans l'en-tête.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize)]
pub struct KdfParams {
    /// Mémoire, en Kio.
    pub memory_kib: u32,
    /// Nombre de passes.
    pub iterations: u32,
    /// Nombre de voies parallèles.
    pub parallelism: u32,
}

impl KdfParams {
    /// Réglages par défaut.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            memory_kib: STD_MEMORY_KIB,
            iterations: STD_ITERATIONS,
            parallelism: STD_PARALLELISM,
        }
    }

    /// Réglages du mode paranoïaque.
    #[must_use]
    pub fn paranoid() -> Self {
        Self {
            memory_kib: PAR_MEMORY_KIB,
            iterations: PAR_ITERATIONS,
            parallelism: PAR_PARALLELISM,
        }
    }

    /// Vérifie que les paramètres sont dans des bornes saines.
    ///
    /// # Errors
    ///
    /// Échoue si un réglage est nul, trop petit ou au-delà des bornes absolues.
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            (1..=MAX_PARALLELISM).contains(&self.parallelism),
            "Parallélisme Argon2id invalide : {} (attendu 1..={MAX_PARALLELISM})",
            self.parallelism
        );
        anyhow::ensure!(
            (1..=MAX_ITERATIONS).contains(&self.iterations),
            "Itérations Argon2id invalides : {} (attendu 1..={MAX_ITERATIONS})",
            self.iterations
        );
        // Argon2 impose memory >= 8 × parallelism.
        let min_memory = self.parallelism.saturating_mul(8);
        anyhow::ensure!(
            (min_memory..=MAX_MEMORY_KIB).contains(&self.memory_kib),
            "Mémoire Argon2id invalide : {} Kio (attendu {min_memory}..={MAX_MEMORY_KIB})",
            self.memory_kib
        );
        Ok(())
    }
}

// ─── Types de clés (zéroïsés à la libération) ────────────────────────────────

/// Clé maître dérivée du mot de passe via Argon2id.
///
/// Le matériel réside en mémoire verrouillée (voir [`Secret`]) : jamais swappé,
/// zéroïsé à la libération.
pub struct MasterKey(pub Secret<32>);

/// Sous-clés dérivées de la [`MasterKey`] via HKDF-SHA3-256 (96 bytes au total).
///
/// Layout HKDF :  `[0..32] chacha_key  |  [32..64] aes_key  |  [64..96] mac_key`
///
/// Chaque sous-clé réside en mémoire verrouillée et zéroïsée (voir [`Secret`]).
pub struct SubKeys {
    /// Clé XChaCha20-Poly1305 (chiffrement principal, ou 2e passe en mode paranoïaque).
    pub chacha_key: Secret<32>,
    /// Clé AES-256-GCM (1re passe en mode paranoïaque uniquement).
    pub aes_key: Secret<32>,
    /// Clé pour le MAC BLAKE3 keyed sur l'ensemble du ciphertext.
    pub mac_key: Secret<32>,
}

// ─── Fonctions publiques ──────────────────────────────────────────────────────

/// La mémoire demandée par Argon2id n'est pas disponible.
///
/// Ne dit rien du fichier ni du mot de passe : un autre moment ou un autre
/// ordinateur peut suffire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryShortage;

impl std::fmt::Display for MemoryShortage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Mémoire insuffisante pour Argon2id : fermez d'autres programmes, puis \
             recommencez",
        )
    }
}

impl std::error::Error for MemoryShortage {}

/// Dérive la clé maître depuis le mot de passe avec Argon2id.
///
/// `salt` doit être un sel aléatoire de 32 bytes (généré une seule fois par
/// fichier et stocké dans l'en-tête).
///
/// # Errors
///
/// Échoue si Argon2id refuse `params`, ou avec [`MemoryShortage`] si la mémoire manque.
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; 32],
    params: &KdfParams,
) -> Result<MasterKey> {
    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| anyhow::anyhow!("Paramètres Argon2id invalides : {e}"))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);

    // Mémoire de travail fournie par nous : la crate libère la sienne sans
    // l'effacer, alors que la clé se recalcule à partir des derniers blocs.
    let block_count = argon2.params().block_count();
    let mut blocks = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| MemoryShortage)?;
    blocks.resize(block_count, Block::default());

    let mut key = Secret::zeroed();
    with_clean_stack(|| {
        argon2.hash_password_into_with_memory(
            password,
            salt.as_slice(),
            &mut key[..],
            blocks.as_mut_slice(),
        )
    })
    .map_err(|e| anyhow::anyhow!("Argon2id échoué : {e}"))?;
    Ok(MasterKey(key))
}

/// Dérive les sous-clés depuis la clé maître via HKDF-SHA3-256.
///
/// Produit 96 bytes :
/// - 32 pour `chacha_key` (XChaCha20-Poly1305)
/// - 32 pour `aes_key` (AES-256-GCM, mode paranoïaque)
/// - 32 pour `mac_key` (BLAKE3 keyed hash global)
///
/// # Errors
///
/// Échoue si HKDF refuse la longueur demandée, ce qui n'arrive pas avec 96 bytes.
pub fn derive_subkeys(master_key: &MasterKey, hkdf_salt: &[u8; 32]) -> Result<SubKeys> {
    // Étiquette de séparation de domaine : identifiant fixe du protocole,
    // indépendant de la version du format de fichier (« v1 » ≠ format v2).
    let mut okm = Secret::<96>::zeroed();
    with_clean_stack(|| {
        SimpleHkdf::<Sha3_256>::new(Some(hkdf_salt.as_slice()), &master_key.0[..])
            .expand(b"cryptfile-v1-subkeys", &mut okm[..])
    })
    .map_err(|_| anyhow::anyhow!("HKDF expand échoué"))?;

    let okm: &[u8; 96] = &okm;
    Ok(SubKeys {
        chacha_key: Secret::from_slice(&okm[..32]),
        aes_key: Secret::from_slice(&okm[32..64]),
        mac_key: Secret::from_slice(&okm[64..]),
    })
}

/// Hash de vérification du mot de passe stocké dans l'en-tête.
///
/// Permet de détecter rapidement un mauvais mot de passe sans déchiffrer.
/// Ne compromet pas la sécurité : l'attaquant doit quand même passer par Argon2id.
#[must_use]
pub fn password_verification_hash(master_key: &MasterKey) -> [u8; 32] {
    // « v1 » : étiquette de domaine fixe du protocole, pas la version du format.
    with_clean_stack(|| {
        *blake3::keyed_hash(
            blake3::hash(b"cryptfile-v1-key-verify").as_bytes(),
            &master_key.0[..],
        )
        .as_bytes()
    })
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
