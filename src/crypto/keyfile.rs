//! Traitement des keyfiles.
//!
//! Un keyfile est un fichier quelconque dont le contenu est haché, puis combiné
//! par XOR à la clé maître. Il ajoute un facteur d'authentification indépendant
//! du mot de passe (2FA physique).
//!
//! Deux modes :
//! - **Ordonné** : SHA3-256 incrémental sur `longueur ‖ contenu` de chaque
//!   fichier dans l'ordre fourni (encodage injectif : aucune
//!   ambiguïté de frontières entre keyfiles consécutifs).
//! - **Non-ordonné** : SHA3-256 individuel de chaque fichier, puis SHA3-256 de
//!   la liste **triée** des hashes. Insensible à l'ordre, sans
//!   la malléabilité algébrique d'une combinaison XOR
//!   (problème k-XOR / attaque de Wagner). Les keyfiles au
//!   contenu identique sont rejetés (doublon inutile,
//!   symptôme d'erreur d'utilisation).

use anyhow::{Context, Result};
use rand::RngCore;
use sha3::{Digest, Sha3_256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::crypto::secret::{Secret, with_clean_stack};
use crate::util::to_u64;

/// Clé dérivée des keyfiles (32 bytes), en mémoire verrouillée et zéroïsée.
pub struct KeyfileKey(pub Secret<32>);

impl KeyfileKey {
    /// Retourne `true` si la clé est entièrement nulle (aucun keyfile fourni).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

// ─── Création ────────────────────────────────────────────────────────────────

/// Taille d'un keyfile créé par [`generate_keyfile`] : 256 bits d'aléa.
pub const GENERATED_LEN: usize = 32;

/// Crée dans `dir` un keyfile aléatoire et retourne son chemin.
///
/// Ne remplace jamais un fichier existant. Le fichier est synchronisé sur le
/// disque avant le retour : le perdre rendrait les données irrécupérables.
///
/// # Errors
///
/// Échoue si le fichier ne peut pas être créé, écrit ou synchronisé.
pub fn generate_keyfile(dir: &Path) -> Result<PathBuf> {
    let mut content = Zeroizing::new([0u8; GENERATED_LEN]);
    let mut suffix = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut content[..]);
    // Tiré à part : le nom ne révèle rien du contenu.
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let path = dir.join(format!(
        "fichier-cle-{:08x}.key",
        u32::from_le_bytes(suffix)
    ));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(&path)
        .with_context(|| format!("Création du fichier-clé : {}", path.display()))?;
    if let Err(e) = file.write_all(&content[..]).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&path); // Le nôtre, incomplet.
        return Err(e).with_context(|| format!("Écriture du fichier-clé : {}", path.display()));
    }
    Ok(path)
}

// ─── Hashing ─────────────────────────────────────────────────────────────────

/// Hash les keyfiles dans l'**ordre fourni** (SHA3-256 incrémental).
///
/// Chaque fichier est absorbé sous la forme `longueur (u64 LE) ‖ contenu` :
/// l'encodage est injectif, deux découpages différents des mêmes bytes
/// (ex. `("ab", "c")` vs `("a", "bc")`) donnent des clés différentes.
/// Changer l'ordre des fichiers donne aussi un hash différent.
///
/// # Errors
///
/// Échoue si un keyfile est illisible, vide, ou change pendant la lecture.
pub fn hash_keyfiles_ordered(paths: &[impl AsRef<Path>]) -> Result<KeyfileKey> {
    with_clean_stack(|| hash_ordered(paths))
}

fn hash_ordered(paths: &[impl AsRef<Path>]) -> Result<KeyfileKey> {
    let mut hasher = Sha3_256::new();

    for path in paths {
        let path = path.as_ref();
        let (file, size) = open_keyfile(path)?;
        hasher.update(size.to_le_bytes());
        let read = absorb(&mut hasher, file, path)?;
        anyhow::ensure!(
            read == size,
            "Le fichier-clé a changé pendant sa lecture : {}",
            path.display()
        );
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok(KeyfileKey(Secret::new(digest)))
}

/// Hash les keyfiles de façon **non-ordonnée** (SHA3-256 de la liste triée
/// des SHA3-256 individuels).
///
/// L'ordre n'a pas d'importance : les hashes sont triés avant d'être
/// combinés. Contrairement à une combinaison XOR, cette construction n'est
/// pas algébriquement malléable (pas de problème k-XOR / attaque de Wagner)
/// et un doublon ne peut rien annuler. Les keyfiles au contenu identique
/// sont néanmoins rejetés : un doublon n'ajoute aucune entropie et signale
/// une erreur d'utilisation.
///
/// # Errors
///
/// Échoue si un keyfile est illisible ou vide, ou si deux ont le même contenu.
pub fn hash_keyfiles_unordered(paths: &[impl AsRef<Path>]) -> Result<KeyfileKey> {
    with_clean_stack(|| hash_unordered(paths))
}

fn hash_unordered(paths: &[impl AsRef<Path>]) -> Result<KeyfileKey> {
    let mut known: Vec<(Secret<32>, PathBuf)> = Vec::new();

    for path in paths {
        let path = path.as_ref();
        let (file, _) = open_keyfile(path)?;
        let mut hasher = Sha3_256::new();
        absorb(&mut hasher, file, path)?;
        let hash = Secret::<32>::new(hasher.finalize().into());

        if let Some((_, first)) = known.iter().find(|(h, _)| **h == *hash) {
            anyhow::bail!(
                "Fichiers-clés au contenu identique : {} et {} — retirez le doublon.",
                first.display(),
                path.display()
            );
        }
        known.push((hash, path.to_path_buf()));
    }

    // Tri sur le hash : rend la combinaison indépendante de l'ordre fourni,
    // avec un encodage injectif (hashes de taille fixe concaténés).
    known.sort_unstable_by_key(|(hash, _)| **hash);

    let mut hasher = Sha3_256::new();
    for (hash, _) in &known {
        hasher.update(&hash[..]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(KeyfileKey(Secret::new(digest)))
}

// ─── Mix dans la clé maître ───────────────────────────────────────────────────

/// XOR la `KeyfileKey` dans la clé maître de 32 bytes.
///
/// Combine les deux facteurs d'authentification en un seul matériau de clé.
/// L'opération est symétrique : refaire le XOR avec la même `KeyfileKey`
/// récupère la clé maître d'origine.
pub fn mix_into_master(master: &mut [u8; 32], keyfile_key: &KeyfileKey) {
    for (a, b) in master.iter_mut().zip(keyfile_key.0.iter()) {
        *a ^= b;
    }
}

/// Hash de vérification de la [`KeyfileKey`] stocké dans l'en-tête.
///
/// La clé de vérification est dérivée de la clé maître **pré-mix** (issue du
/// mot de passe via Argon2id) : tester un keyfile candidat exige donc le mot
/// de passe ET le travail Argon2id complet. Avec une clé constante publique,
/// le hash stocké en clair serait un oracle hors-ligne permettant de tester
/// des keyfiles devinables instantanément.
#[must_use]
pub fn keyfile_verification_hash(master_premix: &[u8; 32], keyfile_key: &KeyfileKey) -> [u8; 32] {
    with_clean_stack(|| {
        let verify_key = blake3::keyed_hash(
            blake3::hash(b"cryptfile-v2-keyfile-verify").as_bytes(),
            master_premix,
        );
        *blake3::keyed_hash(verify_key.as_bytes(), &keyfile_key.0[..]).as_bytes()
    })
}

// ─── Helpers internes ─────────────────────────────────────────────────────────

/// Ouvre un keyfile et retourne sa taille, non nulle.
fn open_keyfile(path: &Path) -> Result<(File, u64)> {
    let file = File::open(path)
        .with_context(|| format!("Impossible d'ouvrir le fichier-clé : {}", path.display()))?;
    let size = file
        .metadata()
        .with_context(|| format!("Impossible de lire le fichier-clé : {}", path.display()))?
        .len();
    anyhow::ensure!(size > 0, "Le fichier-clé est vide : {}", path.display());
    Ok((file, size))
}

/// Hache `file` par morceaux et retourne le nombre d'octets lus.
///
/// Mémoire constante, quelle que soit la taille du keyfile.
fn absorb(hasher: &mut Sha3_256, mut file: File, path: &Path) -> Result<u64> {
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Impossible de lire le fichier-clé : {}", path.display())
                });
            }
        };
        hasher.update(buf.get(..n).context("Lecture incohérente")?);
        total = total.saturating_add(to_u64(n));
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
