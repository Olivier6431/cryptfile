//! Vérification d'un fichier chiffré, sans rien écrire sur le disque.
//!
//! Suit les étapes de [`super::decrypt`], avec le même code : tout authentifier, puis
//! tout déchiffrer. Le contenu en clair reste en mémoire, un bloc à la fois.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use indicatif::ProgressBar;

use super::chunks::Progress;
use super::input::{self, Input};
use super::{Changed, DecryptConfig, Encrypted, derive_subkeys, read_header};
use crate::format::header::{Flags, UnsupportedFormat};
use crate::pipeline::archive;
use crate::util::is_cancelled;

/// État d'un fichier chiffré dont tout le contenu a pu être déchiffré.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// Aucun dégât trouvé.
    Intact,
    /// Abîmé, mais réparé en mémoire. Le fichier lui-même n'est pas modifié.
    Repairable {
        /// Nombre de blocs réparés.
        blocks: usize,
    },
}

/// Le fichier est reconnu, mais son contenu ne peut pas être restitué en entier.
///
/// Un mot de passe refusé, une erreur du système, un format inconnu ou un fichier modifié
/// pendant la lecture n'en est pas la preuve, et ne donne donc pas cette erreur.
#[derive(Debug)]
pub struct Unreadable;

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fichier illisible, son contenu ne peut pas être restitué")
    }
}

impl std::error::Error for Unreadable {}

/// Vérifie que `path` se déchiffre en entier, sans rien écrire ni modifier.
///
/// `config.overwrite` et `config.limits` sont sans effet.
///
/// Limite : le système peut servir la lecture depuis son cache. Un défaut physique du
/// disque peut donc échapper à ce contrôle.
///
/// # Errors
///
/// [`Unreadable`] si le fichier est trop abîmé. Échoue aussi, sans conclure sur son état,
/// si le mot de passe ou un keyfile est faux, si le fichier est inaccessible, trop coûteux
/// à ouvrir, d'un format inconnu ou modifié pendant la lecture, ou si l'opération est
/// annulée.
pub fn check_integrity(
    path: &Path,
    config: &DecryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<Integrity> {
    unless_changed(path, || check_once(path, config, progress))
}

/// Rend le verdict de `check`, sauf si le fichier `path` a été modifié ou remplacé
/// entre-temps.
fn unless_changed(path: &Path, check: impl FnOnce() -> Result<Integrity>) -> Result<Integrity> {
    let inaccessible = || format!("Impossible d'ouvrir : {}", path.display());
    let before = state(path).with_context(inaccessible)?;
    let result = check();
    if result.as_ref().is_err_and(is_cancelled) {
        return result;
    }
    // Un autre programme l'écrivait peut-être : aucun verdict ne tient, même bon.
    let after = state(path).with_context(inaccessible)?;
    anyhow::ensure!(before == after, Changed);
    result
}

/// Taille et date de modification du fichier qui porte ce nom.
fn state(path: &Path) -> io::Result<(u64, Option<SystemTime>)> {
    let metadata = fs::metadata(path)?;
    Ok((metadata.len(), metadata.modified().ok()))
}

fn check_once(
    path: &Path,
    config: &DecryptConfig,
    progress: Option<&ProgressBar>,
) -> Result<Integrity> {
    let mut file =
        File::open(path).with_context(|| format!("Impossible d'ouvrir : {}", path.display()))?;
    let recognised = input::has_magic(&mut file)?;
    let mut input = Input::from_file(file, config).map_err(|e| {
        // Sinon, rien ne distingue un fichier abîmé d'un mauvais mot de passe.
        if recognised { unreadable(e) } else { e }
    })?;
    let size = input.size();
    let (header, chunks_len, repaired) = read_header(&mut input, size).map_err(unreadable)?;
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
    let repaired_chunks = content
        .authenticate(progress)
        .and_then(|(plain, repaired)| read_content(plain, header.flags).map(|()| repaired))
        .map_err(unreadable)?;

    Ok(match repaired.saturating_add(repaired_chunks) {
        0 => Integrity::Intact,
        blocks => Integrity::Repairable { blocks },
    })
}

/// Lit tout le contenu en clair, sans le garder.
fn read_content(mut plain: impl Read, flags: Flags) -> Result<()> {
    if flags.contains(Flags::COMPRESSED) {
        read_unpacked(GzDecoder::new(&mut plain), flags)?;
    } else {
        read_unpacked(&mut plain, flags)?;
    }
    // Au-delà de l'archive ou du gzip : le MAC global n'est revérifié qu'à la fin.
    io::copy(&mut plain, &mut io::sink()).context("Déchiffrement échoué")?;
    Ok(())
}

fn read_unpacked(mut content: impl Read, flags: Flags) -> Result<()> {
    if flags.contains(Flags::ARCHIVE) {
        archive::check(&mut content).map_err(|e| {
            // Le détail peut citer un nom de fichier ou un morceau de contenu.
            if is_conclusive(&e) {
                anyhow::anyhow!("Archive invalide ou incomplète")
            } else {
                e
            }
        })?;
    }
    io::copy(&mut content, &mut io::sink()).context("Lecture du contenu")?;
    Ok(())
}

/// Conclut que le fichier est illisible, sauf si l'erreur vient d'ailleurs.
fn unreadable(error: anyhow::Error) -> anyhow::Error {
    if is_conclusive(&error) {
        error.context(Unreadable)
    } else {
        error
    }
}

/// Vrai si `error` vient du contenu lu, et de rien d'autre.
fn is_conclusive(error: &anyhow::Error) -> bool {
    !is_cancelled(error)
        && error.chain().all(|cause| {
            let Some(e) = cause.downcast_ref::<io::Error>() else {
                return !cause.is::<Changed>() && !cause.is::<UnsupportedFormat>();
            };
            // Un code vient du système : accès refusé, disque débranché, mémoire épuisée.
            e.raw_os_error().is_none()
                && matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::InvalidData
                        | io::ErrorKind::InvalidInput
                        | io::ErrorKind::Other
                )
        })
}

#[cfg(test)]
mod tests;
