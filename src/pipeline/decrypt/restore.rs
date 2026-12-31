//! Écriture du contenu déchiffré : fichier ou dossier.
//!
//! Rien n'est écrit en clair ailleurs que dans la sortie elle-même.

use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use flate2::read::GzDecoder;

use crate::pipeline::archive;
use crate::pipeline::limits::{Budget, Limited};
use crate::pipeline::output::{self, Contents, PendingDir, PendingOutput, PublicationError};
use crate::util::Leftover;

/// Écrit `plain` dans le fichier `output`, sous un nom temporaire jusqu'à la fin.
pub(super) fn restore_file(
    mut plain: impl Read,
    compressed: bool,
    output: &Path,
    overwrite: bool,
    budget: Budget<'_>,
) -> Result<()> {
    let mut temp = PendingOutput::create(output, Contents::Clear)?;
    let mut writer = BufWriter::new(Limited {
        inner: temp.file()?,
        budget,
    });
    if compressed {
        std::io::copy(&mut GzDecoder::new(&mut plain), &mut writer)
            .context("Décompression gzip échouée")?;
        read_to_end(&mut plain)?;
    } else {
        std::io::copy(&mut plain, &mut writer).context("Déchiffrement échoué")?;
    }
    writer.flush()?;
    drop(writer);
    temp.sync()?;
    temp.persist(output, overwrite)
}

/// Extrait l'archive tar `plain` dans le dossier `output`.
///
/// Un nouveau dossier est extrait sous un nom temporaire : il n'apparaît que complet et
/// synchronisé.
/// Avec `overwrite`, un dossier qui existait déjà est rempli directement, et laissé tel
/// quel en cas d'échec : il peut contenir d'autres fichiers.
pub(super) fn restore_dir(
    mut plain: impl Read,
    compressed: bool,
    output: &Path,
    overwrite: bool,
    mut budget: Budget<'_>,
) -> Result<()> {
    let cancel = budget.cancel();
    let mut extract = |target: &Path, written: &mut dyn FnMut(PathBuf)| {
        let admit = |size| budget.spend_entry(size);
        if compressed {
            archive::untar(GzDecoder::new(&mut plain), target, admit, written)?;
        } else {
            archive::untar(&mut plain, target, admit, written)?;
        }
        read_to_end(&mut plain)
    };
    let incomplete = |path: &Path| {
        let shown = path.display();
        Leftover(format!("Extraction incomplète, en clair, dans : {shown}"))
    };

    // Sinon, ce dossier vient d'apparaître : ne pas y mélanger deux contenus.
    if overwrite && output.is_dir() {
        // Les autres fichiers de ce dossier ne sont pas à nous : ne pas y toucher.
        let mut written = Vec::new();
        return extract(output, &mut |path| written.push(path))
            .and_then(|()| output::sync_existing(output, &written, cancel))
            .map_err(|error| {
                if error.is::<PublicationError>() {
                    return error; // Complet, mais peut-être pas durable.
                }
                error.context(incomplete(output))
            });
    }
    let mut temp = PendingDir::create(output)?;
    // Avant d'être publié : une erreur du disque ne laisse alors aucun dossier.
    if let Err(error) = extract(temp.path(), &mut |_| ()).and_then(|()| temp.sync(cancel)) {
        let path = temp.path().to_path_buf();
        return match temp.discard() {
            Ok(()) => Err(error),
            Err(_) => Err(error.context(incomplete(&path))),
        };
    }
    temp.persist(output)
}

/// Lit la fin du flux, au-delà de l'archive ou du gzip : le MAC global n'est
/// vérifié qu'à cet endroit.
fn read_to_end(plain: &mut impl Read) -> Result<()> {
    std::io::copy(plain, &mut std::io::sink()).context("Déchiffrement échoué")?;
    Ok(())
}
