//! Déchiffrement du flux par blocs et vérification du MAC global.

use std::io::{BufWriter, Read, Write};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use super::constant_eq;
use crate::crypto::{cipher, kdf};
use crate::format::ecc;
use crate::format::header::{Flags, Header};

pub(in crate::pipeline) fn decrypt_chunks<R: Read>(
    reader: &mut R,
    output: impl Write,
    chunks_total_bytes: u64,
    header: &Header,
    subkeys: &kdf::SubKeys,
    progress: Option<&ProgressBar>,
) -> Result<()> {
    let mut writer = BufWriter::new(output);

    // MAC global : doit correspondre au tag de 32 bytes en fin de fichier.
    // Couvre l'en-tête complet (la re-sérialisation est canonique, donc
    // identique aux bytes du disque déjà validés par le checksum), puis
    // chaque `[ct_len || encoded_chunk]`.
    // Zeroizing : le hasher contient la clé MAC.
    let mut mac_hasher = Zeroizing::new(blake3::Hasher::new_keyed(&subkeys.mac_key));
    mac_hasher.update(&header.to_bytes()?);

    let mut xchacha_nonce = header.xchacha_nonce;
    let mut aes_nonce = header.aes_nonce;
    let mut chunk_index = 0u64;
    let mut bytes_consumed = 0u64;

    let rs_enabled = header.flags.contains(Flags::REED_SOLOMON);

    while bytes_consumed < chunks_total_bytes {
        // ── Lire la longueur du ciphertext original ──────────────────────────
        // Avec RS : champ encodé sur 12 bytes (4 + 8 de parité), réparable
        // jusqu'à 4 bytes corrompus. Sans RS : 4 bytes bruts.
        let len_buf: [u8; 4] = if rs_enabled {
            let mut enc_len = [0u8; crate::pipeline::encrypt::CT_LEN_RS_BYTES];
            reader
                .read_exact(&mut enc_len)
                .context("Lecture ct_len (RS)")?;
            bytes_consumed += enc_len.len() as u64;
            let (decoded, repaired) = ecc::decode_short(&enc_len)
                .with_context(|| format!("ct_len irrécupérable (chunk {chunk_index})"))?;
            if repaired {
                eprintln!("[RS] champ ct_len réparé (chunk {chunk_index})");
            }
            decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("ct_len décodé de taille inattendue"))?
        } else {
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf).context("Lecture ct_len")?;
            bytes_consumed += 4;
            buf
        };
        let ct_len = u32::from_le_bytes(len_buf) as usize;

        // Borne stricte : un chunk légitime ne dépasse jamais CHUNK_SIZE plus
        // deux tags AEAD (cascade paranoïaque). Protège contre une allocation
        // géante sur fichier forgé, avant toute vérification du MAC.
        const MAX_CT_LEN: usize = crate::pipeline::encrypt::CHUNK_SIZE + 2 * cipher::AEAD_TAG_SIZE;
        anyhow::ensure!(
            ct_len <= MAX_CT_LEN,
            "Chunk invalide (ct_len = {ct_len} bytes, max {MAX_CT_LEN}) : fichier corrompu ou forgé"
        );

        // ── Lire les données encodées ────────────────────────────────────────
        // Avec RS : taille = ⌈ct_len / 128⌉ × 136 ; sans RS : taille = ct_len.
        let data_len = if header.flags.contains(Flags::REED_SOLOMON) {
            ct_len.div_ceil(ecc::DATA_BYTES) * ecc::ENCODED_BYTES
        } else {
            ct_len
        };
        let mut data = vec![0u8; data_len];
        reader
            .read_exact(&mut data)
            .context("Lecture chunk encodé")?;
        bytes_consumed += data_len as u64;

        // ── Décodage Reed-Solomon (avec réparation) ─────────────────────────
        let ciphertext: Vec<u8> = if header.flags.contains(Flags::REED_SOLOMON) {
            let result = ecc::decode_slice(&data).context("Décodage RS échoué")?;
            if !result.repaired_blocks.is_empty() {
                eprintln!(
                    "[RS] {} bloc(s) réparé(s) dans le chunk {}",
                    result.repaired_blocks.len(),
                    chunk_index
                );
            }
            if !result.corrupt_blocks.is_empty() {
                // Irréparable : on continue avec les bytes bruts, l'AEAD et
                // le MAC global trancheront.
                eprintln!(
                    "[RS] {} bloc(s) irréparable(s) dans le chunk {}",
                    result.corrupt_blocks.len(),
                    chunk_index
                );
            }
            result.data[..ct_len].to_vec()
        } else {
            data
        };

        // ── Mise à jour MAC ──────────────────────────────────────────────────
        // Sur le ciphertext *pré-RS* (identique à l'encryption) : une
        // corruption disque réparée par RS n'invalide pas le MAC.
        mac_hasher.update(&len_buf);
        mac_hasher.update(&ciphertext);

        // ── Déchiffrement AEAD ───────────────────────────────────────────────
        let plaintext = if header.flags.contains(Flags::PARANOID) {
            cipher::paranoid_decrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                &subkeys.aes_key,
                &aes_nonce,
                chunk_index,
                &ciphertext,
            )
            .with_context(|| format!("Déchiffrement paranoïaque échoué (chunk {})", chunk_index))?
        } else {
            cipher::xchacha_decrypt(
                &subkeys.chacha_key,
                &xchacha_nonce,
                chunk_index,
                &ciphertext,
            )
            .with_context(|| format!("Déchiffrement XChaCha20 échoué (chunk {})", chunk_index))?
        };

        writer.write_all(&plaintext)?;

        // Nonces en lockstep avec l'encryption
        cipher::increment_nonce(&mut xchacha_nonce);
        cipher::increment_nonce(&mut aes_nonce);
        chunk_index += 1;

        if let Some(pb) = progress {
            pb.set_position(bytes_consumed);
        }
    }

    writer.flush()?;

    // ── Vérification du MAC global ───────────────────────────────────────────
    let mut stored_tag = [0u8; 32];
    reader
        .read_exact(&mut stored_tag)
        .context("Lecture du tag d'authentification")?;

    let computed_tag = mac_hasher.finalize();
    if !constant_eq(computed_tag.as_bytes(), &stored_tag) {
        anyhow::bail!("Tag d'authentification invalide : le fichier est corrompu ou a été altéré");
    }

    Ok(())
}
