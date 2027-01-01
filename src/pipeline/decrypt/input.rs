//! Ouverture d'un fichier chiffré, relisible depuis le début.
//!
//! Le même fichier ouvert sert aux deux lectures (vérification puis
//! déchiffrement), et la clé d'une enveloppe déniable n'est dérivée qu'une fois.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result};

use super::{DecryptConfig, deniable};
use crate::crypto::cost::HeavyFile;
use crate::crypto::envelope::{CipherReader, OVERHEAD};
use crate::format::header::{Flags, Header, MAGIC};
use crate::util::to_u64;

/// Flux cryptfile (en-tête compris), sans padding ni enveloppe déniable.
pub(in crate::pipeline) struct Input {
    source: Source,
    size: u64,
}

enum Source {
    Clear(BufReader<File>),
    Deniable(CipherReader<BufReader<File>>),
}

impl Input {
    /// Ouvre `path` et détecte son format.
    pub(in crate::pipeline) fn open(path: &Path, config: &DecryptConfig) -> Result<Self> {
        let file = File::open(path)
            .with_context(|| format!("Impossible d'ouvrir : {}", path.display()))?;
        Self::from_file(file, config)
    }

    /// Lit un fichier déjà ouvert, depuis son début, et détecte son format.
    pub(in crate::pipeline) fn from_file(mut file: File, config: &DecryptConfig) -> Result<Self> {
        let recognisable = has_magic(&mut file)?;
        let file_size = file.metadata().context("Lecture des métadonnées")?.len();
        let mut reader = BufReader::new(file);

        let mut input = if recognisable {
            let size = size_without_padding(&mut reader, file_size)?;
            Self {
                source: Source::Clear(reader),
                size,
            }
        } else {
            // Pas de magic : peut-être une enveloppe déniable (indiscernable
            // d'octets aléatoires). On dérive la clé d'enveloppe et on tente.
            let cipher = deniable::open(&mut reader, file_size, config)?;
            Self {
                source: Source::Deniable(CipherReader::new(reader, cipher)),
                size: file_size
                    .checked_sub(to_u64(OVERHEAD))
                    .context("Fichier trop court")?,
            }
        };
        input.restart()?;
        Ok(input)
    }

    /// Taille du flux, en-tête compris.
    pub(in crate::pipeline) fn size(&self) -> u64 {
        self.size
    }

    /// Revient au début du flux.
    pub(super) fn restart(&mut self) -> Result<()> {
        match &mut self.source {
            Source::Clear(reader) => reader.rewind(),
            Source::Deniable(reader) => reader.restart(to_u64(OVERHEAD)),
        }
        .context("Retour au début du fichier")
    }
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.source {
            Source::Clear(reader) => reader.read(buf),
            Source::Deniable(reader) => reader.read(buf),
        }
    }
}

/// Vrai si `file` commence comme un fichier cryptfile, donc sans déni plausible.
///
/// Revient au début du fichier.
pub(in crate::pipeline) fn has_magic(file: &mut File) -> Result<bool> {
    let mut prefix = [0u8; MAGIC.len()];
    file.rewind().context("Retour au début du fichier")?;
    let read = file.read_exact(&mut prefix);
    file.rewind().context("Retour au début du fichier")?;
    match read {
        Ok(()) => Ok(prefix == MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false), // Trop court.
        Err(e) => Err(e).context("Lecture du début du fichier"),
    }
}

/// Options inscrites dans l'en-tête de `path`, sans mot de passe.
///
/// `None` si ce n'est pas un fichier cryptfile reconnaissable. L'en-tête n'est
/// pas authentifié à ce stade : ne sert qu'à guider l'utilisateur.
#[must_use]
pub fn read_flags(path: &Path) -> Option<Flags> {
    let mut reader = BufReader::new(File::open(path).ok()?);
    Some(Header::read_from(&mut reader).ok()?.flags)
}

/// Refuse `path` si son en-tête demande un Argon2id plus coûteux que d'habitude.
///
/// Permet de contrôler tout un dossier avant de commencer. Un fichier non reconnu
/// est accepté : [`super::decrypt`] refait le contrôle.
///
/// # Errors
///
/// Retourne le fichier et le coût demandé s'il dépasse celui du mode paranoïaque.
pub fn ensure_usual_cost(path: &Path) -> Result<(), HeavyFile> {
    let header = File::open(path)
        .ok()
        .and_then(|file| Header::read_from(&mut BufReader::new(file)).ok());
    let refused = header.and_then(|h| HeavyFile::unless_usual(&h.kdf_params(), &h.argon2_salt));
    refused.map_or(Ok(()), Err)
}

/// Retranche un éventuel padding, dont la taille est écrite en fin de fichier.
fn size_without_padding(reader: &mut BufReader<File>, file_size: u64) -> Result<u64> {
    let flags = Header::read_from(reader)
        .context("Lecture de l'en-tête")?
        .flags;
    if !flags.contains(Flags::PADDED) {
        return Ok(file_size);
    }
    reader
        .seek(SeekFrom::End(-8))
        .context("Seek du trailer de padding")?;
    let mut trailer = [0u8; 8];
    reader
        .read_exact(&mut trailer)
        .context("Lecture du trailer de padding")?;
    Some(u64::from_le_bytes(trailer))
        .filter(|&total_pad| total_pad >= 8)
        .and_then(|total_pad| file_size.checked_sub(total_pad))
        .context("Trailer de padding invalide : fichier corrompu")
}
