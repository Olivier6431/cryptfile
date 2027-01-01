//! Ouverture d'une enveloppe déniable (voir `crypto::envelope`).

use std::io::Read;

use anyhow::{Context, Result};
use chacha20::XChaCha20;

use super::DecryptConfig;
use crate::crypto::envelope::{self, NONCE_LEN, OVERHEAD, SALT_LEN};
use crate::crypto::keyfile::{self, KeyfileKey};
use crate::format::ecc;
use crate::format::header::MAGIC;
use crate::util::to_u64;

/// Cherche le cipher qui ouvre l'enveloppe lue au début de `source`.
pub(super) fn open(
    mut source: impl Read,
    input_size: u64,
    config: &DecryptConfig,
) -> Result<Box<XChaCha20>> {
    anyhow::ensure!(
        input_size > to_u64(OVERHEAD + ecc::ENCODED_BYTES),
        "Ce n'est pas un fichier cryptfile, ou il est incomplet : il est trop court"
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
    envelope::open(
        &config.password,
        &salt,
        &nonce,
        &keyfile_keys,
        &first,
        is_header,
    )?
    // Impossible d'être plus précis : rien ne distingue ces trois causes.
    .context(
        "Mot de passe ou fichier-clé incorrect. Sinon, ce fichier ne vient pas de \
         cryptfile, ou son début est abîmé",
    )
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
