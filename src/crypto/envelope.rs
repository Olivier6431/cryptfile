//! Enveloppe de déni plausible (deniability).
//!
//! ## Principe
//!
//! Le fichier `.crypt` normal (en-tête compris) est enveloppé dans un flux
//! XChaCha20 pur. Le fichier résultant est :
//!
//! ```text
//! SALT (32 bytes, aléatoire) || NONCE (24 bytes, aléatoire) || XChaCha20(fichier normal)
//! ```
//!
//! Aucun magic, aucune structure : la sortie est **indiscernable d'un flux
//! d'octets aléatoires**. Sans le mot de passe, impossible de prouver qu'il
//! s'agit d'un fichier cryptfile.
//!
//! ## Choix de conception
//!
//! - La clé d'enveloppe est dérivée par Argon2id avec les paramètres
//!   **standard fixes** ([`KdfParams::standard`]) : aucune métadonnée ne peut
//!   être stockée en clair, les paramètres font donc partie du protocole.
//!   Conséquence assumée : même si le fichier *intérieur* est en mode
//!   paranoïaque (Argon2id 1 Gio / 8 passes), la couche d'enveloppe reste aux
//!   paramètres standard. Ce n'est pas une faiblesse : l'enveloppe protège la
//!   *dissimulation* (indistinguabilité), pas le secret — celui-ci repose
//!   entièrement sur le chiffrement intérieur, paranoïaque le cas échéant.
//! - L'enveloppe n'est **pas authentifiée** : inutile, le fichier intérieur
//!   l'est intégralement (MAC keyed sur l'en-tête + AEAD par chunk + MAC
//!   global). Toute altération de l'enveloppe est détectée à l'intérieur.
//! - Au déchiffrement, l'enveloppe est détectée automatiquement : si le magic
//!   cryptfile est absent en tête de fichier, on tente l'ouverture déniable.
//!
//! ## Limite de robustesse (point de défaillance unique)
//!
//! Les 56 premiers octets (sel + nonce) n'ont **aucune redondance** : une
//! corruption physique dans cette zone rend le fichier indéchiffrable. C'est
//! inhérent au mode déniable — ajouter de la parité Reed-Solomon y créerait
//! une structure détectable, brisant l'indistinguabilité recherchée. Le mode
//! déniable privilégie donc la dissimulation à la résilience ; pour un fichier
//! critique à archiver longtemps, préférer le mode normal avec `--reed-solomon`.

use std::io::{Read, Write};

use anyhow::Result;
use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};

use crate::crypto::kdf::{self, KdfParams};

/// Taille du sel Argon2id de l'enveloppe.
pub const SALT_LEN: usize = 32;
/// Taille du nonce XChaCha20 de l'enveloppe.
pub const NONCE_LEN: usize = 24;
/// Surcoût total de l'enveloppe en tête de fichier.
pub const OVERHEAD: u64 = (SALT_LEN + NONCE_LEN) as u64;

/// Construit le cipher XChaCha20 de l'enveloppe depuis le mot de passe.
///
/// Paramètres Argon2id fixes (standard) : ils ne peuvent pas être stockés,
/// le fichier ne devant contenir aucune métadonnée lisible.
pub fn envelope_cipher(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<XChaCha20> {
    // MasterKey réside en mémoire verrouillée et est zéroïsée en sortant.
    let key = kdf::derive_master_key(password, salt, &KdfParams::standard())?;
    Ok(XChaCha20::new((&*key.0).into(), nonce.into()))
}

// ─── Adaptateurs de flux ──────────────────────────────────────────────────────

/// Writer qui applique le keystream XChaCha20 avant d'écrire dans `inner`.
pub struct CipherWriter<W: Write> {
    inner: W,
    cipher: XChaCha20,
}

impl<W: Write> CipherWriter<W> {
    pub fn new(inner: W, cipher: XChaCha20) -> Self {
        Self { inner, cipher }
    }
}

impl<W: Write> Write for CipherWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut tmp = buf.to_vec();
        self.cipher.apply_keystream(&mut tmp);
        self.inner.write_all(&tmp)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Reader qui applique le keystream XChaCha20 après lecture depuis `inner`.
pub struct CipherReader<R: Read> {
    inner: R,
    cipher: XChaCha20,
}

impl<R: Read> CipherReader<R> {
    pub fn new(inner: R, cipher: XChaCha20) -> Self {
        Self { inner, cipher }
    }
}

impl<R: Read> Read for CipherReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.cipher.apply_keystream(&mut buf[..n]);
        Ok(n)
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cipher() -> XChaCha20 {
        XChaCha20::new((&[0x42u8; 32]).into(), (&[0x13u8; 24]).into())
    }

    #[test]
    fn writer_reader_roundtrip() {
        let data = b"flux de test pour l'enveloppe deniable";

        let mut encrypted = Vec::new();
        {
            let mut w = CipherWriter::new(&mut encrypted, test_cipher());
            w.write_all(data).unwrap();
            w.flush().unwrap();
        }
        assert_ne!(&encrypted[..], &data[..]); // Bien chiffré.

        let mut r = CipherReader::new(encrypted.as_slice(), test_cipher());
        let mut decrypted = Vec::new();
        r.read_to_end(&mut decrypted).unwrap();
        assert_eq!(&decrypted[..], &data[..]);
    }

    #[test]
    fn keystream_position_survives_split_writes() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();

        // Écriture en plusieurs morceaux de tailles inégales.
        let mut enc_split = Vec::new();
        {
            let mut w = CipherWriter::new(&mut enc_split, test_cipher());
            w.write_all(&data[..7]).unwrap();
            w.write_all(&data[7..300]).unwrap();
            w.write_all(&data[300..]).unwrap();
        }
        // Écriture d'un seul bloc : keystream identique attendu.
        let mut enc_whole = Vec::new();
        {
            let mut w = CipherWriter::new(&mut enc_whole, test_cipher());
            w.write_all(&data).unwrap();
        }
        assert_eq!(enc_split, enc_whole);
    }
}
