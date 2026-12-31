//! Archivage/extraction de dossiers via le format tar, en streaming.
//!
//! Utilisé pour chiffrer des dossiers entiers en un seul `.crypt` :
//!   dossier/ → tar (streamé, jamais écrit en clair) → chiffrement
//!   déchiffrement → tar (temp vérifié par MAC) → extraction
//!
//! Les entrées sont stockées à la racine de l'archive (préfixe `.`) :
//! l'extraction dans un dossier cible restaure directement le contenu.

use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result};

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

/// Extrait un flux tar `reader` dans le dossier `output_dir` (créé si absent).
///
/// Restaure l'arborescence complète. `tar::Archive::unpack` neutralise les
/// chemins qui tenteraient de sortir de `output_dir` (path traversal).
///
/// # Errors
///
/// Échoue si l'archive est invalide ou si un élément ne peut pas être écrit.
pub fn untar<R: Read>(reader: R, output_dir: &Path) -> Result<()> {
    let mut ar = tar::Archive::new(reader);
    ar.unpack(output_dir)
        .with_context(|| format!("Extraction vers : {}", output_dir.display()))?;
    Ok(())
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
        untar(tar_bytes.as_slice(), &dst).unwrap();

        assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"contenu A");
        assert_eq!(
            fs::read(dst.join("sub").join("b.bin")).unwrap(),
            [0u8, 1, 2, 3]
        );
    }
}
