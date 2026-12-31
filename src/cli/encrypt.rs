//! Commande `encrypt`.

use anyhow::{Context, Result};
use zeroize::Zeroizing;

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::encrypt::EncryptConfig;
use cryptfile::pipeline::output::ensure_available;
use cryptfile::pipeline::{ensure_keyfiles_outside, verify_encrypted};
use cryptfile::util::progress;

use super::args::EncryptArgs;
use super::password::read_password_confirm;
use super::paths::{default_dir_output, default_encrypt_output, ensure_output_outside_dir};
use super::shred::shred_dir;

pub fn run(args: EncryptArgs) -> Result<()> {
    let password = read_password_confirm(args.password.as_deref())?;

    anyhow::ensure!(
        !(args.pad && args.deniable),
        "--pad et --deniable sont incompatibles"
    );

    if args.deniable {
        eprintln!(
            "ℹ  Mode déniable : pensez à donner un nom neutre au fichier de sortie — \
             l'extension .crypt trahirait sa nature."
        );
    }

    if args.shred {
        ensure_keyfiles_outside(&args.input, &args.keyfiles)?;
    }

    let mut flags = Flags::empty();
    if args.paranoid {
        flags |= Flags::PARANOID;
    }
    if args.reed_solomon {
        flags |= Flags::REED_SOLOMON;
    }
    if args.compress {
        flags |= Flags::COMPRESSED;
    }
    if args.pad {
        flags |= Flags::PADDED;
    }
    if !args.keyfiles.is_empty() {
        flags |= Flags::KEYFILE;
    }
    if args.keyfile_ordered {
        flags |= Flags::KEYFILE_ORDERED;
    }

    // Le mode paranoïaque renforce aussi la KDF (1 Gio / 8 passes),
    // sauf si l'utilisateur a fourni ses propres valeurs.
    let base_kdf = if args.paranoid {
        KdfParams::paranoid()
    } else {
        KdfParams::standard()
    };
    let kdf_params = KdfParams {
        memory_kib: args.argon2_memory.unwrap_or(base_kdf.memory_kib),
        iterations: args.argon2_iter.unwrap_or(base_kdf.iterations),
        parallelism: base_kdf.parallelism,
    };

    if args.input.is_dir() && args.per_file {
        // Mode explicite : chiffrement de chaque fichier du dossier individuellement.
        // ⚠ Révèle les noms, tailles et l'arborescence des fichiers.
        let files: Vec<_> = walkdir::WalkDir::new(&args.input)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| !e.path().to_string_lossy().ends_with(".crypt"))
            .collect();

        // Tout vérifier d'abord, pour ne pas s'arrêter au milieu du dossier.
        for entry in &files {
            ensure_available(&default_encrypt_output(entry.path()), args.force)?;
        }

        println!("{} fichier(s) à chiffrer…", files.len());

        for entry in &files {
            let path = entry.path();
            let output = default_encrypt_output(path);

            let config = EncryptConfig {
                password: Zeroizing::new(password.as_bytes().to_vec()),
                keyfiles: args.keyfiles.clone(),
                keyfile_ordered: args.keyfile_ordered,
                flags,
                kdf_params: kdf_params.clone(),
                comment: args.comment.clone().unwrap_or_default(),
                deniable: args.deniable,
                overwrite: args.force,
            };

            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let label = path.file_name().unwrap_or_default().to_string_lossy();
            let pb = progress::encrypt_bar(&label, size);
            cryptfile::pipeline::encrypt::encrypt(path, &output, &config, Some(&pb))?;
            pb.finish_with_message(format!("✓ {label}.crypt"));
            if args.shred {
                verify_encrypted(path, &output, &config)?;
                cryptfile::util::secure_delete(path)?;
            }
        }

        println!(
            "✓ {} fichier(s) chiffré(s) dans {}",
            files.len(),
            args.input.display()
        );
    } else if args.input.is_dir() {
        // Défaut dossier : archive tar streamée → un seul .crypt.
        // Ne révèle ni les noms, ni les tailles, ni l'arborescence.
        let output = args
            .output
            .unwrap_or_else(|| default_dir_output(&args.input));
        ensure_output_outside_dir(&args.input, &output)?;

        let total_bytes: u64 = walkdir::WalkDir::new(&args.input)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();

        let config = EncryptConfig {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            keyfiles: args.keyfiles,
            keyfile_ordered: args.keyfile_ordered,
            flags,
            kdf_params,
            comment: args.comment.unwrap_or_default(),
            deniable: args.deniable,
            overwrite: args.force,
        };

        let label = args.input.file_name().unwrap_or_default().to_string_lossy();
        let pb = progress::encrypt_bar(&label, total_bytes);
        cryptfile::pipeline::encrypt_dir(&args.input, &output, &config, Some(&pb))?;
        pb.finish_with_message(format!("✓ Dossier chiffré → {}", output.display()));

        if args.shred {
            println!("Vérification avant suppression…");
            verify_encrypted(&args.input, &output, &config)?;
            shred_dir(&args.input)?;
        }
    } else {
        let output = args
            .output
            .unwrap_or_else(|| default_encrypt_output(&args.input));

        let config = EncryptConfig {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            keyfiles: args.keyfiles,
            keyfile_ordered: args.keyfile_ordered,
            flags,
            kdf_params,
            comment: args.comment.unwrap_or_default(),
            deniable: args.deniable,
            overwrite: args.force,
        };

        let input_size = std::fs::metadata(&args.input)
            .with_context(|| format!("Impossible d'accéder à : {}", args.input.display()))?
            .len();

        let pb = progress::encrypt_bar(
            &args.input.file_name().unwrap_or_default().to_string_lossy(),
            input_size,
        );
        cryptfile::pipeline::encrypt::encrypt(&args.input, &output, &config, Some(&pb))?;
        pb.finish_with_message(format!("✓ Chiffré → {}", output.display()));
        if args.shred {
            println!("Vérification avant suppression…");
            verify_encrypted(&args.input, &output, &config)?;
            cryptfile::util::secure_delete(&args.input)?;
        }
    }

    Ok(())
}
