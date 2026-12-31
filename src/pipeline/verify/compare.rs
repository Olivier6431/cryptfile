//! Comparaison d'une archive tar déchiffrée avec un dossier.

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use tar::EntryType;

use crate::util::Cancel;
use crate::util::locked_file::LockedFile;

/// Éléments dont le contenu a été comparé, et rien d'autre.
#[derive(Debug)]
pub(super) struct Contents {
    pub(super) files: Vec<LockedFile>,
    /// Dossiers, sans la racine.
    pub(super) dirs: Vec<PathBuf>,
}

/// Compare une archive tar au dossier `dir`, dans les deux sens.
///
/// Chaque fichier est verrouillé avant d'être lu, et le reste.
pub(super) fn compare_archive(reader: impl Read, dir: &Path, cancel: &Cancel) -> Result<Contents> {
    let mut contents = Contents {
        files: Vec::new(),
        dirs: Vec::new(),
    };
    let mut archived = HashSet::new();
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries().context("Lecture de l'archive")? {
        let entry = entry.context("Lecture de l'archive")?;
        let relative = relative_path(&entry.path().context("Chemin invalide dans l'archive")?)?;
        let is_root = relative.as_os_str().is_empty();
        let path = dir.join(&relative);
        match entry.header().entry_type() {
            EntryType::Directory => {
                // Un lien n'est pas suivi : son contenu est hors du dossier.
                let metadata = fs::symlink_metadata(&path)
                    .with_context(|| format!("Accès à : {}", path.display()))?;
                anyhow::ensure!(
                    metadata.is_dir(),
                    "Un lien remplace ce dossier : {}",
                    path.display()
                );
                if !is_root {
                    contents.dirs.push(path);
                }
            }
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => {
                let locked = LockedFile::open(&path)?;
                anyhow::ensure!(
                    same_content(entry, cancel.reader(locked.file()))?,
                    "Diffère de l'archive : {}",
                    path.display()
                );
                contents.files.push(locked);
            }
            other => anyhow::bail!(
                "Élément spécial ({other:?}) impossible à vérifier : {}",
                path.display()
            ),
        }
        anyhow::ensure!(
            archived.insert(relative) || is_root,
            "Présent deux fois dans l'archive : {}",
            dir.display()
        );
    }

    // Un élément absent de l'archive ne serait pas restitué. Un élément de
    // l'archive absent du dossier a déjà provoqué une erreur ci-dessus.
    for entry in walkdir::WalkDir::new(dir).min_depth(1) {
        let entry = entry.context("Parcours du dossier")?;
        let relative = entry.path().strip_prefix(dir)?;
        anyhow::ensure!(
            archived.contains(relative),
            "Absent de l'archive : {}",
            entry.path().display()
        );
    }
    Ok(contents)
}

/// Chemin sans `.`. Refuse tout ce qui sortirait du dossier.
fn relative_path(path: &Path) -> Result<PathBuf> {
    path.components()
        .filter(|c| !matches!(c, Component::CurDir))
        .map(|c| match c {
            Component::Normal(name) => Ok(name),
            _ => anyhow::bail!("Chemin interdit dans l'archive : {}", path.display()),
        })
        .collect()
}

fn same_content(a: impl Read, b: impl Read) -> Result<bool> {
    let mut hashes = [blake3::Hasher::new(), blake3::Hasher::new()];
    hashes[0].update_reader(a).context("Lecture de l'archive")?;
    hashes[1]
        .update_reader(b)
        .context("Relecture de la source")?;
    Ok(hashes[0].finalize() == hashes[1].finalize())
}
