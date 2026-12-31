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
//! - La clé d'enveloppe dépend du mot de passe **et des keyfiles**, avec les
//!   paramètres Argon2id **paranoïaques fixes** : rien ne peut être stocké en
//!   clair, ils font donc partie du protocole. L'enveloppe permet de tester un
//!   mot de passe (le magic apparaît) : elle doit coûter au moins autant que
//!   le fichier intérieur, sinon elle servirait de raccourci à un attaquant.
//!   [`ensure_covers`] refuse donc des réglages intérieurs plus coûteux.
//! - L'ancienne enveloppe (mot de passe seul, paramètres standard) n'est plus
//!   produite, mais reste lisible.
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
//! critique à archiver longtemps, préférer le mode normal avec Reed-Solomon.

use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::Result;
use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use hkdf::SimpleHkdf;
use rand::RngCore;
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::crypto::kdf::{self, KdfParams, MasterKey};
use crate::crypto::keyfile::KeyfileKey;
use crate::crypto::secret::{Secret, with_clean_stack};

/// Taille du sel Argon2id de l'enveloppe.
pub const SALT_LEN: usize = 32;
/// Taille du nonce XChaCha20 de l'enveloppe.
pub const NONCE_LEN: usize = 24;
/// Surcoût total de l'enveloppe en tête de fichier.
pub const OVERHEAD: u64 = (SALT_LEN + NONCE_LEN) as u64;

/// Étiquette de séparation de domaine de la clé d'enveloppe.
const KEY_LABEL: &[u8] = b"cryptfile-v2-deniable-envelope";

/// Paramètres Argon2id de l'enveloppe. Les tests unitaires les allègent ; les
/// tests de `tests/compat.rs` utilisent les vrais.
fn envelope_params() -> KdfParams {
    if cfg!(test) {
        KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        }
    } else {
        KdfParams::paranoid()
    }
}

/// Refuse un fichier intérieur dont la dérivation coûte plus que l'enveloppe.
pub fn ensure_covers(inner: &KdfParams) -> Result<()> {
    let max = KdfParams::paranoid();
    let cost = |p: &KdfParams| u64::from(p.memory_kib) * u64::from(p.iterations);
    anyhow::ensure!(
        inner.memory_kib <= max.memory_kib && cost(inner) <= cost(&max),
        "Avec le déni plausible, Argon2id est limité à {} Kio et {} passes",
        max.memory_kib,
        max.iterations
    );
    Ok(())
}

/// Début d'enveloppe à écrire tel quel, et cipher à appliquer à la suite.
pub struct Sealed {
    /// Sel et nonce, à écrire en clair au début du fichier.
    pub prefix: [u8; OVERHEAD as usize],
    /// Flux qui chiffre la suite du fichier.
    pub cipher: Box<XChaCha20>,
}

/// Prépare une nouvelle enveloppe, avec un sel et un nonce aléatoires.
pub fn seal(password: &[u8], keyfile_key: Option<&KeyfileKey>) -> Result<Sealed> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let master = kdf::derive_master_key(password, &salt, &envelope_params())?;
    let key = envelope_key(&master, &salt, keyfile_key)?;

    let mut prefix = [0u8; OVERHEAD as usize];
    prefix[..SALT_LEN].copy_from_slice(&salt);
    prefix[SALT_LEN..].copy_from_slice(&nonce);
    Ok(Sealed {
        prefix,
        cipher: new_cipher(&key, &nonce),
    })
}

/// Cherche le cipher qui ouvre l'enveloppe, format actuel puis ancien.
///
/// `keyfile_keys` liste les combinaisons à essayer (l'ordre des keyfiles n'est
/// pas connu à ce stade). `is_header` reconnaît le premier bloc déchiffré.
pub fn open(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    keyfile_keys: &[Option<KeyfileKey>],
    first_block: &[u8],
    is_header: impl Fn(&[u8]) -> bool,
) -> Result<Option<Box<XChaCha20>>> {
    let opens = |key: &Secret<32>| {
        let mut block = first_block.to_vec();
        new_cipher(key, nonce).apply_keystream(&mut block);
        is_header(&block)
    };

    let master = kdf::derive_master_key(password, salt, &envelope_params())?;
    for keyfile_key in keyfile_keys {
        let key = envelope_key(&master, salt, keyfile_key.as_ref())?;
        if opens(&key) {
            return Ok(Some(new_cipher(&key, nonce)));
        }
    }

    // Ancien format : la clé d'enveloppe est directement la clé maître.
    let legacy = kdf::derive_master_key(password, salt, &KdfParams::standard())?;
    Ok(opens(&legacy.0).then(|| new_cipher(&legacy.0, nonce)))
}

/// Combine mot de passe étiré et keyfiles en une clé d'enveloppe (HKDF).
fn envelope_key(
    master: &MasterKey,
    salt: &[u8; SALT_LEN],
    keyfile_key: Option<&KeyfileKey>,
) -> Result<Secret<32>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(&master.0[..]);
    if let Some(k) = keyfile_key {
        ikm.extend_from_slice(&k.0[..]);
    }
    let mut key = Secret::zeroed();
    with_clean_stack(|| {
        SimpleHkdf::<Sha3_256>::new(Some(salt), &ikm).expand(KEY_LABEL, &mut key[..])
    })
    .map_err(|_| anyhow::anyhow!("HKDF expand échoué"))?;
    Ok(key)
}

/// Sur le tas : déplacer le cipher ne copie pas son état, qui contient la clé.
fn new_cipher(key: &Secret<32>, nonce: &[u8; NONCE_LEN]) -> Box<XChaCha20> {
    with_clean_stack(|| Box::new(XChaCha20::new((&**key).into(), nonce.into())))
}

// ─── Adaptateurs de flux ──────────────────────────────────────────────────────

/// Writer qui applique le keystream XChaCha20 avant d'écrire dans `inner`.
pub struct CipherWriter<W: Write> {
    inner: W,
    cipher: Box<XChaCha20>,
}

impl<W: Write> CipherWriter<W> {
    /// Chiffre avec `cipher` tout ce qui est écrit dans `inner`.
    pub fn new(inner: W, cipher: Box<XChaCha20>) -> Self {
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
    cipher: Box<XChaCha20>,
}

impl<R: Read> CipherReader<R> {
    /// Déchiffre avec `cipher` tout ce qui est lu depuis `inner`.
    pub fn new(inner: R, cipher: Box<XChaCha20>) -> Self {
        Self { inner, cipher }
    }
}

impl<R: Read + Seek> CipherReader<R> {
    /// Reprend la lecture du début : `start` est la position du premier octet
    /// chiffré dans `inner`.
    pub fn restart(&mut self, start: u64) -> std::io::Result<()> {
        self.inner.seek(SeekFrom::Start(start))?;
        self.cipher.try_seek(0u64).map_err(std::io::Error::other)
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

    fn test_cipher() -> Box<XChaCha20> {
        Box::new(XChaCha20::new(
            (&[0x42u8; 32]).into(),
            (&[0x13u8; 24]).into(),
        ))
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
