//! Commande `shred`.

use std::path::Path;

use anyhow::{Context, Result};

use cryptfile::util::progress;

use super::args::ShredArgs;

pub fn run(args: ShredArgs) -> Result<()> {
    for path in &args.files {
        if args.crypto {
            crypto_shred_single(path)?;
        } else {
            shred_single(path)?;
        }
    }
    Ok(())
}

fn crypto_shred_single(path: &Path) -> Result<()> {
    let file_size = std::fs::metadata(path)
        .with_context(|| format!("Impossible d'accéder à : {}", path.display()))?
        .len();

    // Total approximatif : passe de chiffrement + passe d'écrasement aléatoire.
    let pb = progress::shred_bar(
        &path.file_name().unwrap_or_default().to_string_lossy(),
        file_size.saturating_mul(2),
    );

    cryptfile::util::crypto_shred_with_progress(path, Some(&pb))?;
    pb.finish_with_message(format!("✓ Crypto-supprimé : {}", path.display()));

    Ok(())
}

pub fn shred_single(path: &Path) -> Result<()> {
    let file_size = std::fs::metadata(path)
        .with_context(|| format!("Impossible d'accéder à : {}", path.display()))?
        .len();

    let pb = progress::shred_bar(
        &path.file_name().unwrap_or_default().to_string_lossy(),
        file_size,
    );

    cryptfile::util::secure_delete_with_progress(path, Some(&pb))?;
    pb.finish_with_message(format!("✓ Supprimé  : {}", path.display()));

    Ok(())
}

/// Supprime de façon sécurisée chaque fichier du dossier, puis le dossier lui-même.
pub fn shred_dir(dir: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file() {
            shred_single(entry.path())?;
        }
    }
    std::fs::remove_dir_all(dir)
        .with_context(|| format!("Suppression du dossier : {}", dir.display()))?;
    println!("✓ Dossier source supprimé : {}", dir.display());
    Ok(())
}
