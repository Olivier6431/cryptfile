//! Chiffrement du flux par blocs, compression et suivi de progression.

use std::io::{Read, Write};

use anyhow::{Context, Result};
use indicatif::ProgressBar;

use super::{CHUNK_SIZE, EncryptConfig};
use crate::crypto::{cipher, kdf};
use crate::format::ecc;
use crate::format::header::{Flags, Header};

const GZIP_LEVEL: flate2::Compression = flate2::Compression::new(6);

/// Branche la compression streamée éventuelle puis chiffre le flux.
pub(super) fn encrypt_source<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: &EncryptConfig,
    header: &Header,
    subkeys: &kdf::SubKeys,
    xchacha_nonce: [u8; 24],
    aes_nonce: [u8; 12],
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let progress_reader = ProgressReader::new(&mut *reader, progress.cloned());

    if config.flags.contains(Flags::COMPRESSED) {
        let mut compressed = flate2::read::GzEncoder::new(progress_reader, GZIP_LEVEL);
        encrypt_inner(&mut compressed, writer, header, subkeys, xchacha_nonce, aes_nonce)
    } else {
        let mut progress_reader = progress_reader;
        encrypt_inner(&mut progress_reader, writer, header, subkeys, xchacha_nonce, aes_nonce)
    }
}

// ─── Implémentation interne ───────────────────────────────────────────────────

fn encrypt_inner(
    reader: &mut impl Read,
    writer: &mut impl Write,
    header: &Header,
    subkeys: &kdf::SubKeys,
    mut xchacha_nonce: [u8; 24],
    mut aes_nonce: [u8; 12],
) -> Result<()> {
    // En-tête : RS-encodé sur le disque, mais le MAC couvre les bytes *bruts*
    // (une réparation RS au déchiffrement ne doit pas invalider le MAC).
    let header_bytes = header.to_bytes()?;
    writer
        .write_all(&header.to_bytes_encoded()?)
        .context("Écriture de l'en-tête")?;

    // MAC global : couvre l'en-tête brut puis `[ct_len || ciphertext]` (pré-RS)
    // pour chaque chunk. Sans lui, un attaquant pourrait altérer flags,
    // commentaire ou params KDF en recalculant le checksum (non clé) du header.
    let mut mac_hasher = blake3::Hasher::new_keyed(&subkeys.mac_key);
    mac_hasher.update(&header_bytes);

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut chunk_index = 0u64;

    loop {
        let n = read_full(reader, &mut buf)?;
        if n == 0 {
            break;
        }
        let plaintext = &buf[..n];

        // Chiffrement AEAD (standard ou cascade paranoïaque)
        let ciphertext = if header.flags.contains(Flags::PARANOID) {
            cipher::paranoid_encrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                &subkeys.aes_key,
                &aes_nonce,
                chunk_index,
                plaintext,
            )?
        } else {
            cipher::xchacha_encrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                chunk_index,
                plaintext,
            )?
        };

        // Longueur du ciphertext original (avant RS, utile au décodage)
        let ct_len_bytes = (ciphertext.len() as u32).to_le_bytes();

        // MAC sur `ct_len` et ciphertext *pré-RS* : une corruption disque
        // réparée par la parité RS reste ainsi transparente pour le MAC global.
        mac_hasher.update(&ct_len_bytes);
        mac_hasher.update(&ciphertext);

        // Reed-Solomon optionnel : couvre le ciphertext ET le champ ct_len
        // (déplace `ciphertext`, aucune copie sinon).
        if header.flags.contains(Flags::REED_SOLOMON) {
            writer.write_all(&ecc::encode_short(&ct_len_bytes))?;
            writer.write_all(&ecc::encode_slice(&ciphertext))?;
        } else {
            writer.write_all(&ct_len_bytes)?;
            writer.write_all(&ciphertext)?;
        }

        // Nonces incrémentaux pour éviter toute réutilisation entre chunks
        cipher::increment_nonce(&mut xchacha_nonce);
        cipher::increment_nonce(&mut aes_nonce);
        chunk_index += 1;
    }

    // Tag d'authentification global (32 bytes)
    let auth_tag = mac_hasher.finalize();
    writer
        .write_all(auth_tag.as_bytes())
        .context("Écriture du tag d'authentification")?;
    writer.flush()?;

    Ok(())
}

// ─── Progression ─────────────────────────────────────────────────────────────

/// Reader qui reporte les bytes de plaintext lus sur une barre de progression.
///
/// Placé sous le `GzEncoder` éventuel : la barre suit toujours la position dans
/// le fichier source, que la compression soit active ou non.
struct ProgressReader<R> {
    inner: R,
    pb: Option<ProgressBar>,
    pos: u64,
}

impl<R> ProgressReader<R> {
    fn new(inner: R, pb: Option<ProgressBar>) -> Self {
        Self { inner, pb, pos: 0 }
    }
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        if let Some(pb) = &self.pb {
            pb.set_position(self.pos);
        }
        Ok(n)
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Remplit `buf` en effectuant autant de `read()` que nécessaire.
/// Retourne 0 uniquement si le lecteur est en fin de stream.
///
/// Réessaie sur `ErrorKind::Interrupted` (signal reçu pendant l'appel),
/// conformément à la convention POSIX — sinon un signal bénin ferait échouer
/// tout le chiffrement.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(total)
}
