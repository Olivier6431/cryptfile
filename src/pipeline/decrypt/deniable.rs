//! Ouverture d'une enveloppe déniable (voir `crypto::envelope`).

use std::io::{Cursor, Read};

use anyhow::{Context, Result};

use super::DecryptConfig;
use crate::crypto::envelope::{self, CipherReader, NONCE_LEN, OVERHEAD, SALT_LEN};
use crate::crypto::keyfile::{self, KeyfileKey};
use crate::format::ecc;
use crate::format::header::MAGIC;

/// Flux intérieur déchiffré : premier bloc déjà lu, puis suite de la source.
type InnerReader<R> = CipherReader<std::io::Chain<Cursor<[u8; ecc::ENCODED_BYTES]>, R>>;

/// Ouvre l'enveloppe et retourne le flux cryptfile intérieur et sa taille.
pub(super) fn open<R: Read>(
    mut source: R,
    input_size: u64,
    config: &DecryptConfig,
) -> Result<(InnerReader<R>, u64)> {
    anyhow::ensure!(
        input_size > OVERHEAD + ecc::ENCODED_BYTES as u64,
        "Pas un fichier cryptfile (magic absent) et trop court pour une enveloppe déniable"
    );
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    let mut first = [0u8; ecc::ENCODED_BYTES];
    source
        .read_exact(&mut salt)
        .context("Lecture du sel d'enveloppe")?;
    source
        .read_exact(&mut nonce)
        .context("Lecture du nonce d'enveloppe")?;
    source
        .read_exact(&mut first)
        .context("Lecture du premier bloc")?;

    let keyfile_keys = keyfile_candidates(config)?;
    let cipher = envelope::open(
        &config.password,
        &salt,
        &nonce,
        &keyfile_keys,
        &first,
        is_header,
    )?
    .context(
        "Ni un fichier cryptfile en clair, ni une enveloppe déniable \
                 déchiffrable avec ce mot de passe et ces keyfiles",
    )?;

    let inner = CipherReader::new(Cursor::new(first).chain(source), cipher);
    Ok((inner, input_size - OVERHEAD))
}

/// L'ordre des keyfiles n'est indiqué que dans l'en-tête, encore chiffré : on
/// essaie les deux modes, puis sans keyfile s'ils étaient superflus.
fn keyfile_candidates(config: &DecryptConfig) -> Result<Vec<Option<KeyfileKey>>> {
    let mut keys = Vec::new();
    if !config.keyfiles.is_empty() {
        keys.push(Some(keyfile::hash_keyfiles_ordered(&config.keyfiles)?));
        // Échoue sur des doublons, qui n'existent qu'en mode ordonné.
        keys.extend(
            keyfile::hash_keyfiles_unordered(&config.keyfiles)
                .ok()
                .map(Some),
        );
    }
    keys.push(None);
    Ok(keys)
}

/// Reconnaît le premier bloc d'en-tête, même légèrement corrompu.
fn is_header(block: &[u8]) -> bool {
    ecc::decode_slice(block).is_ok_and(|d| d.data.starts_with(&MAGIC))
}
