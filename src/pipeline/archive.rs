//! Archivage/extraction de dossiers via le format tar, en streaming.
//!
//! Utilisé pour chiffrer des dossiers entiers en un seul `.crypt` :
//!   dossier/ → tar (streamé, jamais écrit en clair) → chiffrement
//!   déchiffrement → tar (temp vérifié par MAC) → extraction
//!
//! Les entrées sont stockées à la racine de l'archive (préfixe `.`) :
//! l'extraction dans un dossier cible restaure directement le contenu.

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};

use crate::util::to_u64;

/// Archive récursivement `dir` dans `writer` (flux tar).
///
/// Conçu pour écrire dans un pipe : le contenu en clair ne touche jamais
/// le disque sous forme d'archive intermédiaire.
///
/// # Errors
///
/// Échoue si un élément de `dir` est illisible ou si l'écriture échoue.
pub fn dir_to_tar<W: Write>(dir: &Path, writer: W) -> Result<()> {
    let mut builder = tar::Builder::new(writer);
    builder
        .append_dir_all(".", dir)
        .with_context(|| format!("Archivage de : {}", dir.display()))?;
    builder.finish().context("Finalisation de l'archive tar")?;
    Ok(())
}

/// Taille maximale des informations d'un élément (nom long, attributs), que la crate
/// `tar` garde en mémoire.
const MAX_METADATA: u64 = 8 * 1024 * 1024;

/// Extrait un flux tar `reader` dans le dossier `output_dir`, qui doit exister.
///
/// Restaure l'arborescence complète. `tar::Entry::unpack_in` neutralise les
/// chemins qui tenteraient de sortir de `output_dir` (path traversal).
///
/// `admit` reçoit la taille de chaque élément avant son écriture, et peut la refuser.
/// La taille est celle du fichier restitué, même s'il est stocké sans ses trous.
///
/// `written` reçoit le chemin de chaque élément une fois écrit.
///
/// # Errors
///
/// Échoue si l'archive est invalide, si `admit` refuse un élément ou s'il ne peut pas
/// être écrit.
pub fn untar<R: Read>(
    reader: R,
    output_dir: &Path,
    mut admit: impl FnMut(u64) -> io::Result<()>,
    mut written: impl FnMut(PathBuf),
) -> Result<()> {
    // Sous Windows, donne un chemin sans limite de longueur.
    let output = output_dir
        .canonicalize()
        .with_context(|| format!("Accès à : {}", output_dir.display()))?;
    let context = || format!("Extraction vers : {}", output_dir.display());

    let allowance = Cell::new(MAX_METADATA);
    let mut archive = tar::Archive::new(Capped {
        inner: reader,
        allowance: &allowance,
    });
    // Comme `tar::Archive::unpack`, les dossiers passent en dernier : leurs droits
    // pourraient empêcher d'y écrire.
    let mut dirs = Vec::new();
    for entry in archive.entries().with_context(context)? {
        let mut entry = entry.with_context(context)?;
        let size = entry.size();
        admit(size).with_context(context)?;
        // Le contenu, puis les informations de l'élément suivant.
        allowance.set(size.saturating_add(MAX_METADATA));
        if entry.header().entry_type().is_dir() {
            dirs.push(entry);
        } else {
            let path = destination(&output, &entry.path().with_context(context)?);
            // Faux si l'élément est ignoré, car il sortirait du dossier.
            if entry.unpack_in(&output).with_context(context)? {
                written(path);
            }
        }
    }
    dirs.sort_by(|a, b| b.path_bytes().cmp(&a.path_bytes()));
    for mut dir in dirs {
        let path = destination(&output, &dir.path().with_context(context)?);
        if dir.unpack_in(&output).with_context(context)? {
            written(path);
        }
    }
    Ok(())
}

/// Lit une archive tar jusqu'au bout, sans rien écrire.
///
/// # Errors
///
/// Échoue si l'archive est invalide ou incomplète.
pub(super) fn check(reader: impl Read) -> Result<()> {
    let context = "Lecture de l'archive";
    let allowance = Cell::new(MAX_METADATA);
    let mut archive = tar::Archive::new(Capped {
        inner: reader,
        allowance: &allowance,
    });
    // Passer à l'élément suivant lit le contenu du précédent. Ses trous ne sont pas
    // reconstitués : ils peuvent être immenses.
    for entry in archive.entries().context(context)? {
        let size = entry.context(context)?.size();
        allowance.set(size.saturating_add(MAX_METADATA));
    }
    // Le remplissage de fin, sans limite de taille.
    allowance.set(u64::MAX);
    Ok(())
}

/// Endroit où `tar` écrit l'élément `name` : il ignore les racines et les `.`.
fn destination(output: &Path, name: &Path) -> PathBuf {
    let parts = name
        .components()
        .filter(|c| matches!(c, Component::Normal(_)));
    output.join(parts.collect::<PathBuf>())
}

/// Lecteur arrêté après `allowance` octets.
struct Capped<'a, R> {
    inner: R,
    allowance: &'a Cell<u64>,
}

impl<R: Read> Read for Capped<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.allowance.get();
        if left == 0 && !buf.is_empty() {
            return Err(io::Error::other(
                "Informations d'un élément trop longues : archive piégée ou abîmée",
            ));
        }
        let max = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let buf = buf.get_mut(..max).ok_or(io::ErrorKind::InvalidInput)?;
        let read = self.inner.read(buf)?;
        self.allowance.set(left.saturating_sub(to_u64(read)));
        Ok(read)
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn tar_untar_roundtrip_preserves_tree() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"contenu A").unwrap();
        fs::write(src.join("sub").join("b.bin"), [0u8, 1, 2, 3]).unwrap();

        let mut tar_bytes = Vec::new();
        dir_to_tar(&src, &mut tar_bytes).unwrap();

        let dst = tmp.path().join("dst");
        fs::create_dir(&dst).unwrap();
        untar(tar_bytes.as_slice(), &dst, |_| Ok(()), |_| ()).unwrap();

        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"contenu A");
        assert_eq!(
            fs::read(dst.join("sub").join("b.bin")).unwrap(),
            [0u8, 1, 2, 3]
        );
    }

    fn header(kind: tar::EntryType, name: &str, size: u64) -> tar::Header {
        let mut header = tar::Header::new_gnu();
        header.set_path(name).unwrap();
        header.set_entry_type(kind);
        header.set_mode(0o644);
        header.set_size(size);
        header.set_cksum();
        header
    }

    /// Un fichier à trous occupe peu dans l'archive, mais tout sur le disque.
    #[test]
    fn size_with_holes_is_announced_before_writing() {
        let mut sparse = header(tar::EntryType::GNUSparse, "a", 0);
        let real = 1u64 << 40;
        let gnu = sparse.as_gnu_mut().unwrap();
        gnu.sparse[0].set_offset(real);
        gnu.sparse[0].set_length(0);
        gnu.set_real_size(real);
        sparse.set_cksum();
        let mut builder = tar::Builder::new(Vec::new());
        builder.append(&sparse, io::empty()).unwrap();
        let bytes = builder.into_inner().unwrap();

        let tmp = TempDir::new().unwrap();
        let mut announced = Vec::new();
        let result = untar(
            &bytes[..],
            tmp.path(),
            |size| {
                announced.push(size);
                Err(io::Error::other("trop grand"))
            },
            |_| (),
        );
        assert!(result.is_err());
        assert_eq!(announced, [real]);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn endless_name_is_refused_without_filling_the_memory() {
        let endless = header(tar::EntryType::GNULongName, "././@LongLink", 1 << 40);
        let bytes = endless.as_bytes().chain(io::repeat(b'a'));
        let tmp = TempDir::new().unwrap();
        let error = untar(bytes, tmp.path(), |_| Ok(()), |_| ()).unwrap_err();
        assert!(format!("{error:#}").contains("trop longues"), "{error:#}");
    }
}
