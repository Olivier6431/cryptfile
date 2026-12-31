//! Vérification d'un fichier chiffré, sans rien écrire sur le disque.
//!
//! Suit les étapes de [`super::decrypt`], avec le même code : tout authentifier, puis
//! tout déchiffrer. Le contenu en clair reste en mémoire, un bloc à la fois.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use indicatif::ProgressBar;

use super::chunks::Progress;
use super::input::{self, Input};
use super::{DecryptConfig, Encrypted, derive_subkeys, read_header};
use crate::format::header::Flags;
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
/// Un mot de passe refusé ou une erreur du disque n'en est pas la preuve, et ne donne
/// donc pas cette erreur.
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
/// si le mot de passe ou un keyfile est faux, si le fichier est inaccessible ou trop
/// coûteux à ouvrir, ou si l'opération est annulée.
pub fn check_integrity(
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
        archive::check(&mut content)?;
    }
    io::copy(&mut content, &mut io::sink()).context("Lecture du contenu")?;
    Ok(())
}

/// Conclut que le fichier est illisible, sauf si l'erreur vient d'ailleurs.
fn unreadable(error: anyhow::Error) -> anyhow::Error {
    // Un code du système : lecture refusée, disque débranché ou défectueux.
    let from_system = error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.raw_os_error().is_some())
    });
    if from_system || is_cancelled(&error) {
        return error;
    }
    error.context(Unreadable)
}

#[cfg(test)]
mod tests;
