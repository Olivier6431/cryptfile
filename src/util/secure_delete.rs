//! Suppression de fichiers — approche honnête sur les systèmes modernes.
//!
//! ## Ce que cette fonction fait
//!
//! 1. **Écrase une fois** le contenu du fichier avec des octets aléatoires
//!    cryptographiquement sûrs (OsRng), puis appelle `fsync`.
//! 2. **Tronque** le fichier à 0 octet (retire la référence à la taille réelle).
//! 3. **Renomme** avec un nom de 16 hex aléatoires (masque le nom dans le répertoire).
//! 4. **Supprime** le fichier.
//!
//! ## Ce que cette fonction ne peut PAS garantir
//!
//! > **Sur tout système moderne, la suppression sécurisée par écrasement
//! > n'est pas fiable.** Ce n'est pas un bug de cette implémentation —
//! > c'est une limite fondamentale du matériel et des systèmes de fichiers.
//!
//! | Scénario | Pourquoi l'écrasement ne suffit pas |
//! |----------|-------------------------------------|
//! | **SSD / NVMe** avec *wear leveling* | Le contrôleur écrit dans un nouveau bloc physique ; l'ancien reste intact dans la zone de sur-provisionnement |
//! | **Systèmes de fichiers journalisés** (NTFS, ext4, APFS) | Le journal conserve une copie des blocs *avant* l'écrasement |
//! | **Filesystems copy-on-write** (btrfs, ZFS, APFS) | L'écrasement en place est impossible par conception |
//! | **Snapshots / VSS / LVM / cloud** | Les snapshots préservent les blocs hors de portée |
//! | **Disques en réseau (NAS, SMB, NFS)** | Le serveur distant peut journaliser ou snapshoter |
//!
//! ## La vraie solution
//!
//! - **Chiffrement du disque entier dès le départ** (BitLocker, LUKS, FileVault) :
//!   les blocs récupérés ne contiennent que du ciphertext sans la clé de volume.
//! - **`ATA Secure Erase` / `NVMe Sanitize`** : commandes hardware qui effacent
//!   la table de mapping interne du contrôleur — seule vraie méthode sur SSD.
//!
//! ## Pourquoi une seule passe (pas 3 comme Gutmann)
//!
//! Les méthodes multi-passes (DoD 5220.22-M, Gutmann 35 passes) ont été conçues
//! pour les disques magnétiques des années 1990. Sur un disque magnétique moderne
//! (>1996), **une seule passe suffit** : la densité de données est si élevée que
//! la rémanence magnétique des données précédentes ne peut pas être lue, même en
//! laboratoire. Sur SSD, les passes supplémentaires n'ont aucun effet, et usent
//! le disque inutilement.
//!
//! Source : Wright et al., "Overwriting Hard Drive Data: The Great Wiping Controversy", 2008.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use rand::RngCore;

/// Taille de chaque bloc d'écriture lors de l'écrasement.
const WRITE_CHUNK: usize = 64 * 1024; // 64 KiB

/// Nombre de passes d'écrasement : **1**.
///
/// Intentionnellement 1 — voir la documentation du module.
pub const OVERWRITE_PASSES: usize = 1;

// ─── API publique ─────────────────────────────────────────────────────────────

/// Supprime `path` avec les meilleures garanties possibles au niveau fichier.
///
/// Voir la documentation du module pour les limitations inhérentes.
pub fn secure_delete(path: &Path) -> Result<()> {
    secure_delete_with_progress(path, None)
}

/// Variante avec barre de progression.
pub fn secure_delete_with_progress(path: &Path, pb: Option<&ProgressBar>) -> Result<()> {
    let meta =
        fs::metadata(path).with_context(|| format!("Fichier inaccessible : {}", path.display()))?;

    if !meta.is_file() {
        anyhow::bail!(
            "Suppression sécurisée uniquement sur les fichiers réguliers : {}",
            path.display()
        );
    }

    let file_size = meta.len();

    if file_size > 0 {
        // Passe unique : données aléatoires + fsync.
        overwrite_random(path, file_size, pb).context("Écrasement aléatoire échoué")?;
        // Troncature à 0 (retire la taille réelle des métadonnées).
        truncate_to_zero(path).context("Troncature échouée")?;
    }

    // Renommage : masque le nom de fichier dans le répertoire.
    let anon = anonymous_path(path);
    let to_delete = match fs::rename(path, &anon) {
        Ok(()) => anon,
        Err(_) => path.to_path_buf(), // Fallback si rename impossible (cross-device, permissions).
    };

    fs::remove_file(&to_delete)
        .with_context(|| format!("Suppression impossible : {}", to_delete.display()))?;

    Ok(())
}

// ─── Implémentation ───────────────────────────────────────────────────────────

fn overwrite_random(path: &Path, file_size: u64, pb: Option<&ProgressBar>) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("Ouverture en écriture : {}", path.display()))?;

    file.seek(SeekFrom::Start(0))
        .context("Seek début de fichier")?;

    let mut buf = vec![0u8; WRITE_CHUNK];
    let mut rng = rand::rngs::OsRng;
    let mut remaining = file_size;

    while remaining > 0 {
        let n = (remaining as usize).min(WRITE_CHUNK);
        rng.fill_bytes(&mut buf[..n]);
        file.write_all(&buf[..n])
            .context("Écriture aléatoire échouée")?;
        remaining -= n as u64;

        if let Some(pb) = pb {
            pb.inc(n as u64);
        }
    }

    file.flush()?;
    // Force l'écriture sur le support physique. Sur SSD, le contrôleur peut
    // ignorer la localisation réelle des blocs, mais on fait notre mieux.
    file.sync_all().context("fsync échoué")?;

    Ok(())
}

fn truncate_to_zero(path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("{}", path.display()))?;
    file.set_len(0).context("Troncature à 0 échouée")?;
    file.sync_all().context("fsync après troncature échoué")?;
    Ok(()) // handle dropped (fermé) ici, avant remove_file
}

/// Génère un chemin avec un nom aléatoire de 16 hex-chars dans le même répertoire.
fn anonymous_path(path: &Path) -> PathBuf {
    let mut rng = rand::rngs::OsRng;
    let mut bytes = [0u8; 8];
    rng.fill_bytes(&mut bytes);
    let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();

    path.parent().unwrap_or_else(|| Path::new(".")).join(name)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
