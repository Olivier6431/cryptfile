//! Chemins de sortie par défaut et vérifications.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// `file.txt` → `file.txt.crypt`
pub fn default_encrypt_output(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_owned();
    s.push(".crypt");
    PathBuf::from(s)
}

/// `dossier` (ou `dossier/`) → `dossier.crypt`, à côté du dossier.
pub fn default_dir_output(dir: &Path) -> PathBuf {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    dir.with_file_name(format!("{name}.crypt"))
}

/// Refuse un fichier de sortie situé dans le dossier à archiver :
/// le tar tenterait d'inclure sa propre sortie en cours d'écriture.
pub fn ensure_output_outside_dir(dir: &Path, output: &Path) -> Result<()> {
    let dir_canon = std::fs::canonicalize(dir)
        .with_context(|| format!("Impossible d'accéder à : {}", dir.display()))?;

    let out_parent = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // Le fichier de sortie n'existe pas encore : on canonicalise son parent.
    if let Ok(parent_canon) = std::fs::canonicalize(out_parent) {
        anyhow::ensure!(
            !parent_canon.starts_with(&dir_canon),
            "Le fichier de sortie {} est à l'intérieur du dossier à chiffrer — \
             choisissez une destination extérieure.",
            output.display()
        );
    }
    Ok(())
}

/// `file.txt.crypt` → `file.txt`  |  `file.crypt` → `file`  |  `other` → `other.dec`
pub fn default_decrypt_output(input: &Path) -> PathBuf {
    let name = input.as_os_str().to_string_lossy();
    if let Some(stripped) = name.strip_suffix(".crypt") {
        PathBuf::from(stripped.to_string())
    } else {
        input.with_extension("dec")
    }
}
