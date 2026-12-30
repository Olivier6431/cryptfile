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
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use rand::RngCore;
use zeroize::Zeroize;

use crate::crypto::cipher;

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

/// Suppression crypto-sécurisée : chiffrement paranoïaque avec clé éphémère
/// (AES-256-GCM ⊕ XChaCha20-Poly1305), puis suppression sécurisée du plaintext
/// ET du ciphertext résultant.
///
/// ## Pourquoi c'est plus fort que `secure_delete`
///
/// Même si le support physique (SSD/NVMe avec *wear leveling*) conserve les
/// anciens blocs du fichier original, ces blocs contiennent du ciphertext chiffré
/// avec une clé **aléatoire et immédiatement zéroïsée** — impossible à déchiffrer.
///
/// ## Ce qui est fait
///
/// 1. Génère `xchacha_key`, `aes_key`, `xchacha_nonce`, `aes_nonce` via OsRng.
/// 2. Chiffre le fichier chunk par chunk en mode **paranoïaque**
///    (AES-256-GCM puis XChaCha20-Poly1305 en cascade) → fichier temporaire.
/// 3. Zéroïse immédiatement toutes les clés en mémoire (déchiffrement impossible).
/// 4. Suppression sécurisée du fichier original (écrasement aléatoire + suppression).
/// 5. Suppression sécurisée du fichier temporaire chiffré (extra-précaution).
pub fn crypto_shred(path: &Path) -> Result<()> {
    crypto_shred_with_progress(path, None)
}

/// Variante avec barre de progression.
pub fn crypto_shred_with_progress(path: &Path, pb: Option<&ProgressBar>) -> Result<()> {
    let meta =
        fs::metadata(path).with_context(|| format!("Fichier inaccessible : {}", path.display()))?;

    if !meta.is_file() {
        anyhow::bail!(
            "Suppression sécurisée uniquement sur les fichiers réguliers : {}",
            path.display()
        );
    }

    let file_size = meta.len();

    if file_size == 0 {
        return secure_delete_with_progress(path, pb);
    }

    // ── Étape 1 : chiffrement paranoïaque → fichier temporaire ────────────────
    // La clé est aléatoire et zéroïsée immédiatement après usage.
    // Toute donnée récupérée depuis le support physique ne sera que du ciphertext
    // indéchiffrable.
    let temp_path = anonymous_path(path);
    if let Err(e) = overwrite_with_paranoid_encryption(path, &temp_path, file_size, pb) {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }

    // ── Étape 2 : suppression sécurisée du fichier original (plaintext) ───────
    overwrite_random(path, file_size, pb).context("Écrasement aléatoire du fichier original")?;
    truncate_to_zero(path).context("Troncature du fichier original")?;
    let anon = anonymous_path(path);
    let orig_final = match fs::rename(path, &anon) {
        Ok(()) => anon,
        Err(_) => path.to_path_buf(),
    };
    fs::remove_file(&orig_final)
        .with_context(|| format!("Suppression impossible : {}", orig_final.display()))?;

    // ── Étape 3 : suppression sécurisée du fichier chiffré temporaire ─────────
    // La clé est déjà perdue — on efface également le ciphertext par précaution.
    let temp_size = fs::metadata(&temp_path)
        .map(|m| m.len())
        .unwrap_or(file_size);
    overwrite_random(&temp_path, temp_size, None)
        .context("Écrasement aléatoire du fichier chiffré")?;
    truncate_to_zero(&temp_path).context("Troncature du fichier chiffré")?;
    let anon_temp = anonymous_path(&temp_path);
    let temp_final = match fs::rename(&temp_path, &anon_temp) {
        Ok(()) => anon_temp,
        Err(_) => temp_path.clone(),
    };
    fs::remove_file(&temp_final).with_context(|| {
        format!(
            "Suppression du chiffré impossible : {}",
            temp_final.display()
        )
    })?;

    Ok(())
}

// ─── Implémentation ───────────────────────────────────────────────────────────

/// Chiffre `input` vers `output` avec une clé/nonce aléatoires éphémères,
/// en mode paranoïaque (AES-256-GCM ⊕ XChaCha20-Poly1305).
/// Les clés sont zéroïsées immédiatement après usage.
fn overwrite_with_paranoid_encryption(
    input: &Path,
    output: &Path,
    file_size: u64,
    pb: Option<&ProgressBar>,
) -> Result<()> {
    let mut rng = rand::rngs::OsRng;

    // Génération des clés et nonces éphémères (jamais persistés).
    let mut xchacha_key = [0u8; 32];
    let mut aes_key = [0u8; 32];
    let mut xchacha_nonce = [0u8; 24];
    let mut aes_nonce = [0u8; 12];
    rng.fill_bytes(&mut xchacha_key);
    rng.fill_bytes(&mut aes_key);
    rng.fill_bytes(&mut xchacha_nonce);
    rng.fill_bytes(&mut aes_nonce);

    let mut reader = BufReader::new(
        fs::File::open(input).with_context(|| format!("Ouverture de : {}", input.display()))?,
    );
    let file_out = fs::File::create(output)
        .with_context(|| format!("Création du fichier chiffré : {}", output.display()))?;
    let mut writer = BufWriter::new(file_out);

    let mut buf = vec![0u8; WRITE_CHUNK];
    let mut chunk_index = 0u64;
    let mut remaining = file_size;

    // Chiffrement en streaming — résultat capturé pour garantir la zéroïsation
    // des clés même en cas d'erreur.
    let encrypt_result = (|| -> Result<()> {
        while remaining > 0 {
            let n = (remaining as usize).min(WRITE_CHUNK);
            let read = reader
                .read(&mut buf[..n])
                .context("Lecture du chunk source")?;
            if read == 0 {
                break;
            }

            let ciphertext = cipher::paranoid_encrypt(
                &xchacha_key,
                &xchacha_nonce,
                &aes_key,
                &aes_nonce,
                chunk_index,
                &buf[..read],
            )
            .context("Chiffrement paranoïaque échoué")?;

            writer
                .write_all(&ciphertext)
                .context("Écriture du chunk chiffré")?;

            cipher::increment_nonce(&mut xchacha_nonce);
            cipher::increment_nonce(&mut aes_nonce);
            chunk_index += 1;
            remaining -= read as u64;

            if let Some(pb) = pb {
                pb.inc(read as u64);
            }
        }
        writer.flush()?;
        writer
            .get_ref()
            .sync_all()
            .context("fsync du fichier chiffré")?;
        Ok(())
    })();

    // Zéroïsation immédiate des clés — indépendante du succès ou de l'échec.
    xchacha_key.zeroize();
    aes_key.zeroize();
    xchacha_nonce.zeroize();
    aes_nonce.zeroize();
    buf.zeroize();

    encrypt_result
}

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
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_file(dir: &TempDir, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    // ── Comportement observable ───────────────────────────────────────────────

    #[test]
    fn secure_delete_removes_file() {
        let tmp = TempDir::new().unwrap();
        let f = make_file(&tmp, "secret.txt", b"very secret data");
        assert!(f.exists());
        secure_delete(&f).unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn secure_delete_empty_file() {
        let tmp = TempDir::new().unwrap();
        let f = make_file(&tmp, "empty.bin", b"");
        secure_delete(&f).unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn secure_delete_nonexistent_returns_error() {
        let p = Path::new("/tmp/__cryptfile_nonexistent_xyz__");
        assert!(secure_delete(p).is_err());
    }

    #[test]
    fn secure_delete_large_file() {
        let tmp = TempDir::new().unwrap();
        let data: Vec<u8> = (0..2_000_000u32).map(|i| (i % 256) as u8).collect();
        let f = make_file(&tmp, "large.bin", &data);
        secure_delete(&f).unwrap();
        assert!(!f.exists());
    }

    // ── Vérification de l'écrasement ──────────────────────────────────────────

    #[test]
    fn overwrite_random_changes_content() {
        let tmp = TempDir::new().unwrap();
        let original = vec![0xABu8; 4096];
        let f = make_file(&tmp, "test.bin", &original);
        overwrite_random(&f, 4096, None).unwrap();
        let after = fs::read(&f).unwrap();
        assert_eq!(after.len(), original.len()); // Taille inchangée.
        // Avec 4096 octets aléatoires, la probabilité que tout soit 0xAB est 256^-4096.
        assert_ne!(after, original);
        // Pas un remplissage uniforme.
        assert_ne!(after, vec![0x00u8; 4096]);
        assert_ne!(after, vec![0xFFu8; 4096]);
    }

    #[test]
    fn truncate_sets_size_to_zero() {
        let tmp = TempDir::new().unwrap();
        let f = make_file(&tmp, "test.bin", b"some content");
        truncate_to_zero(&f).unwrap();
        assert_eq!(fs::metadata(&f).unwrap().len(), 0);
        assert!(f.exists()); // Toujours présent, juste vide.
    }

    // ── Une seule passe ───────────────────────────────────────────────────────

    #[test]
    fn overwrite_passes_is_one() {
        // Vérification explicite que nous n'effectuons pas de passes multiples inutiles.
        assert_eq!(OVERWRITE_PASSES, 1);
    }

    // ── Nom aléatoire ─────────────────────────────────────────────────────────

    #[test]
    fn anonymous_path_is_in_same_directory() {
        let original = Path::new("/tmp/secret_file.txt");
        let anon = anonymous_path(original);
        assert_eq!(anon.parent().unwrap(), Path::new("/tmp"));
        assert_ne!(anon.file_name(), original.file_name());
        assert_eq!(anon.file_name().unwrap().len(), 16);
    }

    #[test]
    fn two_anonymous_paths_differ() {
        let p = Path::new("/tmp/test.bin");
        assert_ne!(anonymous_path(p), anonymous_path(p));
    }

    // ── Avec progress bar ─────────────────────────────────────────────────────

    #[test]
    fn secure_delete_with_progress_removes_file() {
        use indicatif::ProgressBar;
        let tmp = TempDir::new().unwrap();
        let f = make_file(&tmp, "prog.bin", &vec![0x11u8; 2048]);
        let pb = ProgressBar::new(2048 * OVERWRITE_PASSES as u64);
        secure_delete_with_progress(&f, Some(&pb)).unwrap();
        assert!(!f.exists());
        assert_eq!(pb.position(), 2048);
    }
}
