//! Vérification d'un fichier chiffré, avant de supprimer son original ou lui-même.
//!
//! Le fichier chiffré est relu et déchiffré avec le mot de passe et les
//! keyfiles, puis comparé au contenu en clair. Rien n'est écrit sur le disque.
//!
//! Le résultat, [`Verified`], garde ouverts les fichiers comparés : lui seul permet
//! de les supprimer, et il ne supprime qu'eux.
//!
//! Limite : le système peut servir la relecture depuis son cache. Un défaut
//! physique du disque peut donc échapper à ce contrôle.

mod compare;
mod verified;

use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use flate2::read::GzDecoder;

use super::decrypt::input::{self, Input};
use super::decrypt::{self, DecryptConfig, chunks::decrypt_chunks};
use super::encrypt::EncryptConfig;
use super::limits::RestoreLimits;
use crate::crypto::cost::CostPolicy;
use crate::crypto::kdf::SubKeys;
use crate::format::header::{Flags, Header};
use crate::util::Cancel;
use crate::util::locked_file::LockedFile;

use compare::{Contents, compare_archive};
pub use verified::{CAN_DELETE_VERIFIED, PartialDeletion, Verified, ensure_can_delete};

/// Vérifie que `encrypted` restitue exactement `source` (fichier ou dossier).
///
/// À appeler avant de supprimer `source`. `config` est la configuration
/// utilisée pour chiffrer : un fichier qui a d'autres options ou d'autres
/// réglages Argon2id est refusé, même si son contenu est identique.
///
/// # Errors
///
/// Échoue si le fichier ne s'ouvre pas, est déjà abîmé, n'a pas les réglages de
/// `config` ou diffère de `source`, si un des fichiers est utilisé par un autre
/// programme, ou si l'opération est annulée.
pub fn verify_encrypted(
    source: &Path,
    encrypted: &Path,
    config: &EncryptConfig,
) -> Result<Verified> {
    let decryption = DecryptConfig {
        password: config.password.clone(),
        keyfiles: config.keyfiles.clone(),
        keyfile_ordered: config.keyfile_ordered,
        overwrite: false,
        cost: CostPolicy::Exactly(config.kdf_params.clone()),
        // Rien n'est écrit pendant une vérification.
        limits: RestoreLimits::default(),
        cancel: config.cancel.clone(),
    };
    ensure_keyfiles_outside(source, &config.keyfiles)
        .and_then(|()| check(source, encrypted, &decryption, Some(config)))
        .with_context(|| {
            format!(
                "Vérification échouée, original conservé : {}",
                source.display()
            )
        })
}

/// Vérifie que `output` est exactement le contenu de `encrypted`.
///
/// À appeler avant de supprimer `encrypted`. Contrairement à [`verify_encrypted`],
/// accepte un fichier chiffré abîmé mais réparé : c'est `output` qui sera gardé.
///
/// # Errors
///
/// Échoue si `encrypted` ne s'ouvre pas ou diffère de `output`, si un des fichiers
/// est utilisé par un autre programme, ou si l'opération est annulée.
pub fn verify_decrypted(
    output: &Path,
    encrypted: &Path,
    config: &DecryptConfig,
) -> Result<Verified> {
    ensure_keyfiles_outside(encrypted, &config.keyfiles)
        .and_then(|()| check(output, encrypted, config, None))
        .with_context(|| {
            format!(
                "Vérification échouée, fichier chiffré conservé : {}",
                encrypted.display()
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

/// Compare `encrypted` à `plain`. `expected` : réglages imposés au fichier chiffré.
fn check(
    plain: &Path,
    encrypted: &Path,
    config: &DecryptConfig,
    expected: Option<&EncryptConfig>,
) -> Result<Verified> {
    // Verrouillé avant toute lecture, et jusqu'à la fin de la suppression.
    let encrypted = LockedFile::open(encrypted)?;
    let mut file = encrypted
        .file()
        .try_clone()
        .context("Relecture du fichier chiffré")?;
    if let Some(expected) = expected {
        // Avant d'essayer une enveloppe, coûteuse, qui n'a pas été demandée.
        anyhow::ensure!(
            input::has_magic(&mut file)? != expected.deniable,
            UNEXPECTED_SETTINGS
        );
    }

    let mut reader = Input::from_file(file, config)?;
    let size = reader.size();
    let (header, chunks_len, repaired) = decrypt::read_header(&mut reader, size)?;
    // Un lien n'est pas suivi : il n'est ni l'un ni l'autre, et sera refusé.
    let is_dir = fs::symlink_metadata(plain)
        .with_context(|| format!("Impossible d'accéder à : {}", plain.display()))?
        .is_dir();
    if let Some(expected) = expected {
        ensure_expected(&header, is_dir, expected)?;
    }
    anyhow::ensure!(
        header.flags.contains(Flags::ARCHIVE) == is_dir,
        "Le fichier chiffré et « {} » ne sont pas du même type (fichier ou dossier)",
        plain.display()
    );
    let subkeys = decrypt::derive_subkeys(&header, config)?;
    let mut stream = Stream {
        reader,
        chunks_len,
        header,
        subkeys,
        cancel: &config.cancel,
    };

    let (contents, repaired_chunks) = if is_dir {
        stream.compare_dir(plain)?
    } else {
        stream.compare_file(plain)?
    };
    if expected.is_some() {
        ensure_intact(repaired.saturating_add(repaired_chunks))?;
    }
    Ok(Verified::new(plain, contents, encrypted))
}

const UNEXPECTED_SETTINGS: &str = "Le fichier chiffré n'a pas les réglages choisis : \
                                   il a été remplacé ou modifié";

/// Refuse un en-tête différent de celui que `expected` produit, avant tout calcul.
fn ensure_expected(header: &Header, is_dir: bool, expected: &EncryptConfig) -> Result<()> {
    let mut flags = expected.flags;
    flags.set(Flags::ARCHIVE, is_dir);
    anyhow::ensure!(
        header.kdf_params() == expected.kdf_params
            && header.flags == flags
            && header.comment == expected.comment,
        UNEXPECTED_SETTINGS
    );
    Ok(())
}

/// Un fichier qui vient d'être écrit ne devrait pas être déjà abîmé.
fn ensure_intact(repaired: usize) -> Result<()> {
    anyhow::ensure!(
        repaired == 0,
        "Le fichier chiffré est déjà abîmé ({repaired} bloc(s)) : vérifiez votre disque"
    );
    Ok(())
}

/// Contenu chiffré, prêt à être déchiffré en mémoire.
struct Stream<'a> {
    reader: Input,
    chunks_len: u64,
    header: Header,
    subkeys: SubKeys,
    cancel: &'a Cancel,
}

impl Stream<'_> {
    /// Déchiffre tout vers `output`, et retourne le nombre de blocs réparés.
    fn decrypt_to(&mut self, output: impl std::io::Write) -> Result<usize> {
        decrypt_chunks(
            &mut self.reader,
            output,
            self.chunks_len,
            &self.header,
            &self.subkeys,
            self.cancel,
        )
    }

    fn compressed(&self) -> bool {
        self.header.flags.contains(Flags::COMPRESSED)
    }

    fn compare_file(&mut self, plain: &Path) -> Result<(Contents, usize)> {
        let locked = LockedFile::open(plain)?;
        let mut found = blake3::Hasher::new();
        let repaired = if self.compressed() {
            let mut gz = flate2::write::GzDecoder::new(&mut found);
            let repaired = self.decrypt_to(&mut gz)?;
            gz.finish().context("Décompression gzip échouée")?;
            repaired
        } else {
            self.decrypt_to(&mut found)?
        };
        let mut expected = blake3::Hasher::new();
        expected
            .update_reader(self.cancel.reader(locked.file()))
            .context("Relecture du fichier en clair")?;
        // L'égalité de `blake3::Hash` est à temps constant.
        anyhow::ensure!(
            found.finalize() == expected.finalize(),
            "Le contenu chiffré diffère de : {}",
            plain.display()
        );
        let contents = Contents {
            files: vec![locked],
            dirs: Vec::new(),
        };
        Ok((contents, repaired))
    }

    /// Le tar déchiffré passe par un pipe, sans toucher le disque.
    fn compare_dir(&mut self, plain: &Path) -> Result<(Contents, usize)> {
        let (mut pipe_reader, pipe_writer) = std::io::pipe().context("Création du pipe tar")?;
        let (compressed, cancel) = (self.compressed(), self.cancel);
        std::thread::scope(|scope| {
            let decryption = scope.spawn(|| self.decrypt_to(pipe_writer));
            let buffered = BufReader::new(&mut pipe_reader);
            let tar: Box<dyn Read> = if compressed {
                Box::new(GzDecoder::new(buffered))
            } else {
                Box::new(buffered)
            };
            let comparison = compare_archive(tar, plain, cancel);
            // Vider le pipe, même après une différence : le déchiffrement va ainsi
            // jusqu'au MAC global, et son erreur éventuelle est la vraie cause.
            let drained = std::io::copy(&mut pipe_reader, &mut std::io::sink());
            let repaired = decryption
                .join()
                .map_err(|_| anyhow::anyhow!("Panic du thread de déchiffrement"))??;
            drained.context("Lecture de l'archive déchiffrée")?;
            Ok((comparison?, repaired))
        })
    }
}

#[cfg(test)]
mod tests;
