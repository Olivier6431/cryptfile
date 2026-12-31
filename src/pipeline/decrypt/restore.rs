//! Écriture du contenu déchiffré : fichier ou dossier.
//!
//! Rien n'est écrit en clair ailleurs que dans la sortie elle-même.

use std::fs;
use std::io::{BufWriter, ErrorKind, Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use flate2::read::GzDecoder;

use crate::pipeline::archive;
use crate::pipeline::output::PendingOutput;
use crate::util::Leftover;

/// Écrit `plain` dans le fichier `output`, sous un nom temporaire jusqu'à la fin.
pub(super) fn restore_file(
    mut plain: impl Read,
    compressed: bool,
    output: &Path,
    overwrite: bool,
) -> Result<()> {
    let (temp, file) = PendingOutput::create(output)?;
    let mut writer = BufWriter::new(file);
    if compressed {
        std::io::copy(&mut GzDecoder::new(&mut plain), &mut writer)
            .context("Décompression gzip échouée")?;
        read_to_end(&mut plain)?;
    } else {
        std::io::copy(&mut plain, &mut writer).context("Déchiffrement échoué")?;
    }
    writer.flush()?;
    writer
        .get_ref()
        .sync_all()
        .context("fsync du fichier déchiffré")?;
    drop(writer); // Windows ne renomme pas toujours un fichier ouvert.
    temp.persist(output, overwrite)
}

/// Extrait l'archive tar `plain` dans le dossier `output`.
///
/// En cas d'échec, un dossier créé ici est supprimé. Un dossier qui existait
/// déjà est laissé tel quel : il peut contenir d'autres fichiers.
pub(super) fn restore_dir(mut plain: impl Read, compressed: bool, output: &Path) -> Result<()> {
    let created = match fs::create_dir(output) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
        Err(e) => {
            return Err(e).with_context(|| format!("Création de : {}", output.display()));
        }
    };
    let extracted = if compressed {
        archive::untar(GzDecoder::new(&mut plain), output)
    } else {
        archive::untar(&mut plain, output)
    };
    let Err(error) = extracted.and_then(|()| read_to_end(&mut plain)) else {
        return Ok(());
    };
    let incomplete = || Leftover(format!("Extraction incomplète dans : {}", output.display()));
    if created {
        // `remove_dir_all` ne suit pas les liens symboliques.
        return match fs::remove_dir_all(output) {
            Ok(()) => Err(error),
            Err(_) => Err(error.context(incomplete())),
        };
    }
    Err(error.context(incomplete()))
}

/// Lit la fin du flux, au-delà de l'archive ou du gzip : le MAC global n'est
/// vérifié qu'à cet endroit.
fn read_to_end(plain: &mut impl Read) -> Result<()> {
    std::io::copy(plain, &mut std::io::sink()).context("Déchiffrement échoué")?;
    Ok(())
}
