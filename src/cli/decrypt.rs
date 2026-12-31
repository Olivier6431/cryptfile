//! Commande `decrypt`.

use anyhow::{Context, Result};
use zeroize::Zeroizing;

use cryptfile::pipeline::decrypt::DecryptConfig;
use cryptfile::pipeline::output::ensure_available;
use cryptfile::util::{fsync_tree, progress};

use super::args::DecryptArgs;
use super::password::read_password_simple;
use super::paths::default_decrypt_output;
use super::shred::shred_single;

pub fn run(args: DecryptArgs) -> Result<()> {
    let password = read_password_simple(args.password.as_deref())?;

    if args.input.is_dir() {
        // Déchiffrement de chaque .crypt dans le dossier
        let files: Vec<_> = walkdir::WalkDir::new(&args.input)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().to_string_lossy().ends_with(".crypt"))
            .collect();

        // Tout vérifier d'abord, pour ne pas s'arrêter au milieu du dossier.
        for entry in &files {
            ensure_available(&default_decrypt_output(entry.path()), args.force)?;
        }

        println!("{} fichier(s) à déchiffrer…", files.len());

        for entry in &files {
            let path = entry.path();
            let output = default_decrypt_output(path);

            let config = DecryptConfig {
                password: Zeroizing::new(password.as_bytes().to_vec()),
                keyfiles: args.keyfiles.clone(),
                keyfile_ordered: args.keyfile_ordered,
                overwrite: args.force,
            };

            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let label = path.file_name().unwrap_or_default().to_string_lossy();
            let pb = progress::decrypt_bar(&label, size);
            cryptfile::pipeline::decrypt::decrypt(path, &output, &config, Some(&pb))?;
            pb.finish_with_message(format!(
                "✓ {}",
                output.file_name().unwrap_or_default().to_string_lossy()
            ));

            if args.shred {
                fsync_tree(&output)?;
                shred_single(path)?;
            }
        }

        println!(
            "✓ {} fichier(s) déchiffré(s) dans {}",
            files.len(),
            args.input.display()
        );
    } else {
        let output = args
            .output
            .unwrap_or_else(|| default_decrypt_output(&args.input));

        let config = DecryptConfig {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            keyfiles: args.keyfiles,
            keyfile_ordered: args.keyfile_ordered,
            overwrite: args.force,
        };

        let input_size = std::fs::metadata(&args.input)
            .with_context(|| format!("Impossible d'accéder à : {}", args.input.display()))?
            .len();

        let pb = progress::decrypt_bar(
            &args.input.file_name().unwrap_or_default().to_string_lossy(),
            input_size,
        );
        cryptfile::pipeline::decrypt::decrypt(&args.input, &output, &config, Some(&pb))?;
        pb.finish_with_message(format!("✓ Déchiffré → {}", output.display()));

        if args.shred {
            fsync_tree(&output)?;
            shred_single(&args.input)?;
        }
    }

    Ok(())
}
