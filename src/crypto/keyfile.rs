//! Traitement des keyfiles.
//!
//! Un keyfile est un fichier quelconque dont le contenu est haché et XORé dans
//! la clé maître, ajoutant un facteur d'authentification indépendant du mot de
//! passe (2FA physique).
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
use sha3::{Digest, Sha3_256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

use crate::crypto::secret::{Secret, with_clean_stack};

/// Clé dérivée des keyfiles (32 bytes), en mémoire verrouillée et zéroïsée.
pub struct KeyfileKey(pub Secret<32>);

impl KeyfileKey {
    /// Retourne `true` si la clé est entièrement nulle (aucun keyfile fourni).
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

// ─── Hashing ─────────────────────────────────────────────────────────────────

/// Hash les keyfiles dans l'**ordre fourni** (SHA3-256 incrémental).
///
/// Chaque fichier est absorbé sous la forme `longueur (u64 LE) ‖ contenu` :
/// l'encodage est injectif, deux découpages différents des mêmes bytes
/// (ex. `("ab", "c")` vs `("a", "bc")`) donnent des clés différentes.
/// Changer l'ordre des fichiers donne aussi un hash différent.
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
            "Le keyfile a changé pendant sa lecture : {}",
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
pub fn hash_keyfiles_unordered(paths: &[impl AsRef<Path>]) -> Result<KeyfileKey> {
    with_clean_stack(|| hash_unordered(paths))
}

fn hash_unordered(paths: &[impl AsRef<Path>]) -> Result<KeyfileKey> {
    let mut hashes: Vec<(Secret<32>, std::path::PathBuf)> = Vec::new();

    for path in paths {
        let path = path.as_ref();
        let (file, _) = open_keyfile(path)?;
        let mut hasher = Sha3_256::new();
        absorb(&mut hasher, file, path)?;
        let hash = Secret::<32>::new(hasher.finalize().into());

        if let Some((_, first)) = hashes.iter().find(|(h, _)| **h == *hash) {
            anyhow::bail!(
                "Keyfiles au contenu identique : {} et {} — retirez le doublon.",
                first.display(),
                path.display()
            );
        }
        hashes.push((hash, path.to_path_buf()));
    }

    // Tri sur le hash : rend la combinaison indépendante de l'ordre fourni,
    // avec un encodage injectif (hashes de taille fixe concaténés).
    hashes.sort_unstable_by_key(|(hash, _)| **hash);

    let mut hasher = Sha3_256::new();
    for (hash, _) in &hashes {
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

/// Hash de vérification de la KeyfileKey stocké dans l'en-tête.
///
/// La clé de vérification est dérivée de la clé maître **pré-mix** (issue du
/// mot de passe via Argon2id) : tester un keyfile candidat exige donc le mot
/// de passe ET le travail Argon2id complet. Avec une clé constante publique,
/// le hash stocké en clair serait un oracle hors-ligne permettant de tester
/// des keyfiles devinables instantanément.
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
        .with_context(|| format!("Impossible d'ouvrir le keyfile : {}", path.display()))?;
    let size = file
        .metadata()
        .with_context(|| format!("Impossible de lire le keyfile : {}", path.display()))?
        .len();
    anyhow::ensure!(size > 0, "Le keyfile est vide : {}", path.display());
    Ok((file, size))
}

/// Hache `file` par morceaux et retourne le nombre d'octets lus.
///
/// Mémoire constante, quelle que soit la taille du keyfile.
fn absorb(hasher: &mut Sha3_256, mut file: File, path: &Path) -> Result<u64> {
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Impossible de lire le keyfile : {}", path.display())
                });
            }
        };
        hasher.update(&buf[..n]);
        total += n as u64;
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn make_tempfile(content: &[u8]) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        f
    }

    #[test]
    fn ordered_is_deterministic() {
        let f = make_tempfile(b"contenu keyfile A");
        let k1 = hash_keyfiles_ordered(&[f.path()]).unwrap();
        let k2 = hash_keyfiles_ordered(&[f.path()]).unwrap();
        assert_eq!(&k1.0[..], &k2.0[..]);
    }

    #[test]
    fn ordered_is_order_sensitive() {
        let f1 = make_tempfile(b"fichier 1");
        let f2 = make_tempfile(b"fichier 2");

        let k_ab = hash_keyfiles_ordered(&[f1.path(), f2.path()]).unwrap();
        let k_ba = hash_keyfiles_ordered(&[f2.path(), f1.path()]).unwrap();
        assert_ne!(&k_ab.0[..], &k_ba.0[..]);
    }

    #[test]
    fn unordered_is_order_insensitive() {
        let f1 = make_tempfile(b"fichier 1");
        let f2 = make_tempfile(b"fichier 2");

        let k_ab = hash_keyfiles_unordered(&[f1.path(), f2.path()]).unwrap();
        let k_ba = hash_keyfiles_unordered(&[f2.path(), f1.path()]).unwrap();
        assert_eq!(&k_ab.0[..], &k_ba.0[..]);
    }

    #[test]
    fn ordered_has_no_boundary_ambiguity() {
        // ("ab", "c") et ("a", "bc") concatènent les mêmes bytes : l'encodage
        // longueur ‖ contenu doit produire des clés différentes.
        let ab = make_tempfile(b"ab");
        let c = make_tempfile(b"c");
        let a = make_tempfile(b"a");
        let bc = make_tempfile(b"bc");

        let k1 = hash_keyfiles_ordered(&[ab.path(), c.path()]).unwrap();
        let k2 = hash_keyfiles_ordered(&[a.path(), bc.path()]).unwrap();
        assert_ne!(&k1.0[..], &k2.0[..]);
    }

    #[test]
    fn unordered_rejects_duplicate_content() {
        let f = make_tempfile(b"keyfile unique");
        // Le même fichier deux fois s'annulerait par XOR → rejet explicite.
        let err = match hash_keyfiles_unordered(&[f.path(), f.path()]) {
            Err(e) => e,
            Ok(_) => panic!("le doublon aurait dû être rejeté"),
        };
        assert!(err.to_string().contains("identique"));
    }

    #[test]
    fn unordered_rejects_same_content_different_files() {
        let f1 = make_tempfile(b"meme contenu");
        let f2 = make_tempfile(b"meme contenu");
        assert!(hash_keyfiles_unordered(&[f1.path(), f2.path()]).is_err());
    }

    #[test]
    fn different_content_gives_different_key() {
        let f1 = make_tempfile(b"contenu A");
        let f2 = make_tempfile(b"contenu B");
        let k1 = hash_keyfiles_ordered(&[f1.path()]).unwrap();
        let k2 = hash_keyfiles_ordered(&[f2.path()]).unwrap();
        assert_ne!(&k1.0[..], &k2.0[..]);
    }

    #[test]
    fn mix_into_master_is_reversible() {
        let f = make_tempfile(b"mon keyfile");
        let kf_key = hash_keyfiles_ordered(&[f.path()]).unwrap();

        let original_master = [0xAAu8; 32];
        let mut master = original_master;

        mix_into_master(&mut master, &kf_key);
        assert_ne!(master, original_master); // Le mix a modifié la clé.

        mix_into_master(&mut master, &kf_key); // XOR deux fois = identité.
        assert_eq!(master, original_master);
    }

    #[test]
    fn verification_hash_is_deterministic() {
        let f = make_tempfile(b"keyfile");
        let master = [0x77u8; 32];
        let k1 = hash_keyfiles_ordered(&[f.path()]).unwrap();
        let k2 = hash_keyfiles_ordered(&[f.path()]).unwrap();
        assert_eq!(
            keyfile_verification_hash(&master, &k1),
            keyfile_verification_hash(&master, &k2)
        );
    }

    #[test]
    fn verification_hash_depends_on_master_key() {
        // Sans la clé maître (donc sans mot de passe + Argon2id), le hash de
        // vérification ne fournit aucun oracle pour tester des keyfiles.
        let f = make_tempfile(b"keyfile");
        let k = hash_keyfiles_ordered(&[f.path()]).unwrap();
        assert_ne!(
            keyfile_verification_hash(&[0x11u8; 32], &k),
            keyfile_verification_hash(&[0x22u8; 32], &k)
        );
    }

    #[test]
    fn empty_keyfile_returns_error() {
        let f = make_tempfile(b"");
        assert!(hash_keyfiles_ordered(&[f.path()]).is_err());
    }
}
