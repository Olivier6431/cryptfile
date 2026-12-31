//! Vérification d'un fichier chiffré avant la suppression de sa source.
//!
//! Le fichier chiffré est relu et déchiffré avec le mot de passe et les
//! keyfiles, puis comparé à la source. Rien n'est écrit en clair sur le disque.
//!
//! Limite : le système peut servir la relecture depuis son cache. Un défaut
//! physique du disque peut donc échapper à ce contrôle.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use flate2::read::GzDecoder;

use super::decrypt::{self, DecryptConfig, chunks::decrypt_chunks, input::Input};
use super::encrypt::EncryptConfig;
use crate::crypto::cost;
use crate::format::header::Flags;
use crate::util::Cancel;

/// Vérifie que `encrypted` restitue exactement `source` (fichier ou dossier).
///
/// À appeler avant de supprimer `source`. `config` est la configuration
/// utilisée pour chiffrer.
///
/// # Errors
///
/// Échoue si le fichier ne s'ouvre pas, est déjà abîmé ou diffère de `source`, ou si
/// l'opération est annulée.
pub fn verify_encrypted(source: &Path, encrypted: &Path, config: &EncryptConfig) -> Result<()> {
    check(source, encrypted, config).with_context(|| {
        format!(
            "Vérification échouée, original conservé : {}",
            source.display()
        )
    })
}

/// Refuse de supprimer `source` si elle contient un des keyfiles.
///
/// Le fichier chiffré deviendrait indéchiffrable.
///
/// # Errors
///
/// Échoue si un keyfile est dans `source`, ou si un chemin est inaccessible.
pub fn ensure_keyfiles_outside(source: &Path, keyfiles: &[PathBuf]) -> Result<()> {
    let root = fs::canonicalize(source)
        .with_context(|| format!("Impossible d'accéder à : {}", source.display()))?;
    for keyfile in keyfiles {
        let path = fs::canonicalize(keyfile)
            .with_context(|| format!("Impossible d'accéder à : {}", keyfile.display()))?;
        anyhow::ensure!(
            !path.starts_with(&root),
            "Le fichier-clé {} serait supprimé avec la source : déplacez-le d'abord",
            keyfile.display()
        );
    }
    Ok(())
}

fn check(source: &Path, encrypted: &Path, config: &EncryptConfig) -> Result<()> {
    ensure_keyfiles_outside(source, &config.keyfiles)?;
    let cancel = &config.cancel;
    let config = DecryptConfig {
        password: config.password.clone(),
        keyfiles: config.keyfiles.clone(),
        keyfile_ordered: config.keyfile_ordered,
        overwrite: false,
        // Seulement si le chiffrement l'a demandé : le fichier a pu être remplacé.
        allow_heavy: cost::ensure_usual(&config.kdf_params).is_err(),
        cancel: cancel.clone(),
    };

    let mut reader = Input::open(encrypted, &config)?;
    let size = reader.size();
    let (header, chunks_len, repaired) = decrypt::read_header(&mut reader, size)?;
    let subkeys = decrypt::derive_subkeys(&header, &config)?;
    let compressed = header.flags.contains(Flags::COMPRESSED);

    if !header.flags.contains(Flags::ARCHIVE) {
        let mut found = blake3::Hasher::new();
        let repaired_chunks = if compressed {
            let mut gz = flate2::write::GzDecoder::new(&mut found);
            let repaired_chunks =
                decrypt_chunks(&mut reader, &mut gz, chunks_len, &header, &subkeys, cancel)?;
            gz.finish().context("Décompression gzip échouée")?;
            repaired_chunks
        } else {
            decrypt_chunks(
                &mut reader,
                &mut found,
                chunks_len,
                &header,
                &subkeys,
                cancel,
            )?
        };
        let mut expected = blake3::Hasher::new();
        let file =
            File::open(source).with_context(|| format!("Ouverture de : {}", source.display()))?;
        expected
            .update_reader(cancel.reader(file))
            .context("Relecture de la source")?;
        // L'égalité de `blake3::Hash` est à temps constant.
        anyhow::ensure!(
            found.finalize() == expected.finalize(),
            "Le contenu chiffré diffère de la source"
        );
        return ensure_intact(repaired.saturating_add(repaired_chunks));
    }

    // Dossier : le tar déchiffré passe par un pipe, sans toucher le disque.
    let (mut pipe_reader, pipe_writer) = std::io::pipe().context("Création du pipe tar")?;
    std::thread::scope(|scope| {
        let decryption = scope.spawn(|| {
            decrypt_chunks(
                &mut reader,
                pipe_writer,
                chunks_len,
                &header,
                &subkeys,
                cancel,
            )
        });
        let buffered = BufReader::new(&mut pipe_reader);
        let comparison = if compressed {
            compare_archive(GzDecoder::new(buffered), source, cancel)
        } else {
            compare_archive(buffered, source, cancel)
        };
        // Vider le pipe, même après une différence : le déchiffrement va ainsi
        // jusqu'au MAC global, et son erreur éventuelle est la vraie cause.
        let drained = std::io::copy(&mut pipe_reader, &mut std::io::sink());
        let repaired_chunks = decryption
            .join()
            .map_err(|_| anyhow::anyhow!("Panic du thread de déchiffrement"))??;
        drained.context("Lecture de l'archive déchiffrée")?;
        comparison?;
        ensure_intact(repaired.saturating_add(repaired_chunks))
    })
}

/// Un fichier qui vient d'être écrit ne devrait pas être déjà abîmé.
fn ensure_intact(repaired: usize) -> Result<()> {
    anyhow::ensure!(
        repaired == 0,
        "Le fichier chiffré est déjà abîmé ({repaired} bloc(s)) : vérifiez votre disque"
    );
    Ok(())
}

/// Compare une archive tar au dossier `dir`, dans les deux sens.
fn compare_archive(reader: impl Read, dir: &Path, cancel: &Cancel) -> Result<()> {
    let mut archived = HashSet::new();
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries().context("Lecture de l'archive")? {
        let entry = entry.context("Lecture de l'archive")?;
        let relative: PathBuf = entry
            .path()
            .context("Chemin invalide dans l'archive")?
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        let path = dir.join(&relative);
        let same = if entry.header().entry_type().is_dir() {
            path.is_dir()
        } else {
            let file =
                File::open(&path).with_context(|| format!("Ouverture de : {}", path.display()))?;
            same_content(entry, cancel.reader(file))?
        };
        anyhow::ensure!(same, "Diffère de l'archive : {}", path.display());
        archived.insert(relative);
    }

    // Un élément absent de l'archive serait perdu à la suppression du dossier.
    for entry in walkdir::WalkDir::new(dir).min_depth(1) {
        let entry = entry.context("Parcours du dossier source")?;
        let relative = entry.path().strip_prefix(dir)?;
        anyhow::ensure!(
            archived.contains(relative),
            "Absent de l'archive : {}",
            entry.path().display()
        );
    }
    Ok(())
}

fn same_content(a: impl Read, b: impl Read) -> Result<bool> {
    let mut hashes = [blake3::Hasher::new(), blake3::Hasher::new()];
    hashes[0].update_reader(a).context("Lecture de l'archive")?;
    hashes[1]
        .update_reader(b)
        .context("Relecture de la source")?;
    Ok(hashes[0].finalize() == hashes[1].finalize())
}

#[cfg(test)]
mod tests;
