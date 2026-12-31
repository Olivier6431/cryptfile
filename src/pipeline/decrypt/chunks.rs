//! Lecture des blocs chiffrés, vérification du MAC global et déchiffrement.

use std::io::{Cursor, Read, Write};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use super::constant_eq;
use crate::crypto::{cipher, kdf};
use crate::format::ecc;
use crate::format::header::{Flags, Header};
use crate::pipeline::encrypt::{CHUNK_SIZE, CT_LEN_RS_BYTES};
use crate::util::{Cancel, to_u64};

/// Un bloc légitime ne dépasse jamais `CHUNK_SIZE` plus deux tags AEAD (cascade
/// paranoïaque). Évite une allocation géante sur un fichier forgé.
const MAX_CT_LEN: usize = CHUNK_SIZE + 2 * cipher::AEAD_TAG_SIZE;

/// Vérifie le MAC global de tous les blocs, **sans rien déchiffrer**.
///
/// Retourne le nombre de blocs réparés par Reed-Solomon.
pub(super) fn authenticate_chunks(
    reader: impl Read,
    chunks_len: u64,
    header: &Header,
    subkeys: &kdf::SubKeys,
    progress: Progress,
) -> Result<usize> {
    let mut chunks = ChunkReader::new(reader, chunks_len, header, subkeys)?;
    while chunks.next_chunk()?.is_some() {
        progress.advance(chunks.consumed)?;
    }
    Ok(chunks.repaired)
}

/// Déchiffre tous les blocs vers `output`, puis vérifie le MAC global.
///
/// Retourne le nombre de blocs réparés par Reed-Solomon.
pub(in crate::pipeline) fn decrypt_chunks(
    reader: impl Read,
    mut output: impl Write,
    chunks_len: u64,
    header: &Header,
    subkeys: &kdf::SubKeys,
    cancel: &Cancel,
) -> Result<usize> {
    let progress = Progress {
        cancel: Some(cancel),
        ..Default::default()
    };
    let mut plain = PlainReader::new(reader, chunks_len, header, subkeys, progress)?;
    std::io::copy(&mut plain, &mut output)?;
    output.flush()?;
    Ok(plain.chunks.repaired)
}

// ─── Progression ─────────────────────────────────────────────────────────────

/// Avancement d'une des deux lectures, qui comptent chacune pour moitié.
#[derive(Default, Clone, Copy)]
pub(super) struct Progress<'a> {
    pub(super) bar: Option<&'a ProgressBar>,
    /// Position au début de cette lecture.
    pub(super) start: u64,
    pub(super) cancel: Option<&'a Cancel>,
}

impl Progress<'_> {
    /// Appelé après chaque bloc. Échoue si l'opération est annulée.
    fn advance(&self, consumed: u64) -> Result<()> {
        if let Some(bar) = self.bar {
            bar.set_position(self.start.saturating_add(consumed / 2));
        }
        if let Some(cancel) = self.cancel {
            cancel.check()?;
        }
        Ok(())
    }
}

// ─── Blocs chiffrés ──────────────────────────────────────────────────────────

/// Lit les blocs un par un, répare avec Reed-Solomon et calcule le MAC global.
struct ChunkReader<'a, R> {
    reader: R,
    header: &'a Header,
    // Zeroizing : le hasher contient la clé MAC.
    mac: Zeroizing<blake3::Hasher>,
    total: u64,
    consumed: u64,
    index: u64,
    repaired: usize,
    corrupt: usize,
    authenticated: bool,
}

impl<'a, R: Read> ChunkReader<'a, R> {
    fn new(reader: R, total: u64, header: &'a Header, subkeys: &kdf::SubKeys) -> Result<Self> {
        // Le MAC couvre l'en-tête complet (la re-sérialisation est canonique,
        // donc identique aux bytes du disque), puis chaque `[ct_len || bloc]`.
        let mut mac = Zeroizing::new(blake3::Hasher::new_keyed(&subkeys.mac_key));
        mac.update(&header.to_bytes()?);
        Ok(Self {
            reader,
            header,
            mac,
            total,
            consumed: 0,
            index: 0,
            repaired: 0,
            corrupt: 0,
            authenticated: false,
        })
    }

    /// Bloc chiffré suivant. `None` signifie que le MAC global est valide.
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        if self.authenticated {
            return Ok(None);
        }
        if self.consumed >= self.total {
            self.check_tag()?;
            self.authenticated = true;
            return Ok(None);
        }

        let len_buf = self.read_length()?;
        let raw_len = u32::from_le_bytes(len_buf);
        let ct_len = usize::try_from(raw_len)
            .ok()
            .filter(|&len| len <= MAX_CT_LEN)
            .with_context(|| {
                format!(
                    "Chunk invalide (ct_len = {raw_len} bytes, max {MAX_CT_LEN}) : \
                     fichier corrompu ou forgé"
                )
            })?;
        let ciphertext = self.read_data(ct_len)?;

        // Sur le ciphertext *pré-RS* (identique au chiffrement) : une
        // corruption réparée par RS n'invalide pas le MAC.
        self.mac.update(&len_buf);
        self.mac.update(&ciphertext);
        self.index = self.index.checked_add(1).context("Trop de blocs")?;
        Ok(Some(ciphertext))
    }

    /// Avec RS : champ encodé sur 12 bytes (4 + 8 de parité). Sinon 4 bytes.
    fn read_length(&mut self) -> Result<[u8; 4]> {
        if !self.header.flags.contains(Flags::REED_SOLOMON) {
            let mut buf = [0u8; 4];
            self.reader.read_exact(&mut buf).context("Lecture ct_len")?;
            self.consume(buf.len());
            return Ok(buf);
        }
        let mut encoded = [0u8; CT_LEN_RS_BYTES];
        self.reader
            .read_exact(&mut encoded)
            .context("Lecture ct_len (RS)")?;
        self.consume(encoded.len());
        let (decoded, repaired) = ecc::decode_short(&encoded)
            .with_context(|| format!("ct_len irrécupérable (chunk {})", self.index))?;
        self.repaired = self.repaired.saturating_add(usize::from(repaired));
        decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("ct_len décodé de taille inattendue"))
    }

    /// Avec RS : `⌈ct_len / 128⌉ × 136` bytes à décoder. Sinon `ct_len` bytes.
    fn read_data(&mut self, ct_len: usize) -> Result<Vec<u8>> {
        let rs_enabled = self.header.flags.contains(Flags::REED_SOLOMON);
        let data_len = if rs_enabled {
            ecc::encoded_len(ct_len)
        } else {
            ct_len
        };
        let mut data = vec![0u8; data_len];
        self.reader
            .read_exact(&mut data)
            .context("Lecture chunk encodé")?;
        self.consume(data_len);
        if !rs_enabled {
            return Ok(data);
        }
        // Irréparable : on continue avec les bytes bruts, le MAC global et
        // l'AEAD trancheront.
        let mut decoded = ecc::decode_slice(&data).context("Décodage RS échoué")?;
        self.repaired = self.repaired.saturating_add(decoded.repaired_blocks.len());
        self.corrupt = self.corrupt.saturating_add(decoded.corrupt_blocks.len());
        decoded.data.truncate(ct_len);
        Ok(decoded.data)
    }

    /// Compte `len` bytes lus. Au maximum, la lecture des blocs s'arrête et le MAC
    /// tranche.
    fn consume(&mut self, len: usize) {
        self.consumed = self.consumed.saturating_add(to_u64(len));
    }

    fn check_tag(&mut self) -> Result<()> {
        let mut stored_tag = [0u8; 32];
        self.reader
            .read_exact(&mut stored_tag)
            .context("Lecture du tag d'authentification")?;
        if !constant_eq(self.mac.finalize().as_bytes(), &stored_tag) {
            anyhow::ensure!(
                self.corrupt == 0,
                "Le fichier est trop abîmé pour être réparé ({} bloc(s) irréparable(s))",
                self.corrupt
            );
            anyhow::bail!(
                "Tag d'authentification invalide : le fichier est corrompu ou a été altéré"
            );
        }
        Ok(())
    }
}

// ─── Contenu en clair ────────────────────────────────────────────────────────

/// Déchiffre les blocs au fil de la lecture, en mémoire.
///
/// La fin du flux n'est signalée qu'une fois le MAC global vérifié : il faut
/// donc toujours lire jusqu'au bout.
pub(super) struct PlainReader<'a, R> {
    chunks: ChunkReader<'a, R>,
    subkeys: &'a kdf::SubKeys,
    xchacha_nonce: [u8; 24],
    aes_nonce: [u8; 12],
    /// Bloc en clair, effacé dès qu'il est lu.
    current: Cursor<Zeroizing<Vec<u8>>>,
    progress: Progress<'a>,
}

impl<'a, R: Read> PlainReader<'a, R> {
    pub(super) fn new(
        reader: R,
        chunks_len: u64,
        header: &'a Header,
        subkeys: &'a kdf::SubKeys,
        progress: Progress<'a>,
    ) -> Result<Self> {
        Ok(Self {
            chunks: ChunkReader::new(reader, chunks_len, header, subkeys)?,
            subkeys,
            xchacha_nonce: header.xchacha_nonce,
            aes_nonce: header.aes_nonce,
            current: Cursor::default(),
            progress,
        })
    }

    fn next_plaintext(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let index = self.chunks.index;
        let Some(ciphertext) = self.chunks.next_chunk()? else {
            return Ok(None);
        };
        let keys = self.subkeys;
        let plaintext = if self.chunks.header.flags.contains(Flags::PARANOID) {
            cipher::paranoid_decrypt(
                &keys.chacha_key,
                &self.xchacha_nonce,
                &keys.aes_key,
                &self.aes_nonce,
                index,
                &ciphertext,
            )
            .with_context(|| format!("Déchiffrement paranoïaque échoué (chunk {index})"))?
        } else {
            cipher::xchacha_decrypt(&keys.chacha_key, &self.xchacha_nonce, index, &ciphertext)
                .with_context(|| format!("Déchiffrement XChaCha20 échoué (chunk {index})"))?
        };
        let plaintext = Zeroizing::new(plaintext);
        // Nonces en lockstep avec le chiffrement.
        cipher::increment_nonce(&mut self.xchacha_nonce);
        cipher::increment_nonce(&mut self.aes_nonce);
        self.progress.advance(self.chunks.consumed)?;
        Ok(Some(plaintext))
    }
}

impl<R: Read> Read for PlainReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.current.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            match self.next_plaintext().map_err(std::io::Error::other)? {
                Some(plaintext) => self.current = Cursor::new(plaintext),
                None => return Ok(0),
            }
        }
    }
}
