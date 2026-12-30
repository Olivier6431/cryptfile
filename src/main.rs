use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand};
use zeroize::Zeroizing;

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::decrypt::DecryptConfig;
use cryptfile::pipeline::encrypt::EncryptConfig;
use cryptfile::util::progress;

// ─── CLI ──────────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "cryptfile",
    version,
    about = "Chiffrement de fichiers — XChaCha20-Poly1305 + Argon2id",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Chiffrer un fichier
    Encrypt(EncryptArgs),
    /// Déchiffrer un fichier
    Decrypt(DecryptArgs),
    /// Supprimer un ou plusieurs fichiers de façon sécurisée
    Shred(ShredArgs),
}

// ── encrypt ───────────────────────────────────────────────────────────────────

#[derive(Args)]
struct EncryptArgs {
    /// Fichier source à chiffrer
    input: PathBuf,

    /// Fichier de sortie [défaut : <input>.crypt]
    output: Option<PathBuf>,

    /// Mot de passe (si absent : saisie interactive masquée)
    #[arg(short, long)]
    password: Option<String>,

    /// Keyfile(s) à intégrer dans la clé (répétable)
    #[arg(short, long = "keyfile", value_name = "FILE")]
    keyfiles: Vec<PathBuf>,

    /// L'ordre des keyfiles est significatif
    #[arg(long)]
    keyfile_ordered: bool,

    /// Mode paranoïaque : AES-256-GCM ⊕ XChaCha20-Poly1305 en cascade
    #[arg(long, short = 'P')]
    paranoid: bool,

    /// Reed-Solomon : correction d'erreurs sur le ciphertext
    #[arg(long, short = 'r')]
    reed_solomon: bool,

    /// Comprimer avec gzip avant chiffrement.
    /// ⚠ La taille du fichier chiffré révèle la compressibilité du contenu
    /// (fuite par la taille) — à éviter sur des données à structure secrète.
    #[arg(long, short = 'z')]
    compress: bool,

    /// Masquer la taille réelle : padding aléatoire (schéma Padmé) après le
    /// chiffrement. Incompatible avec --deniable.
    #[arg(long)]
    pad: bool,

    /// Commentaire en clair stocké dans l'en-tête
    #[arg(long, value_name = "TEXTE")]
    comment: Option<String>,

    /// Pour un dossier : chiffrer chaque fichier individuellement au lieu
    /// d'une archive unique. ⚠ Révèle les noms, tailles et l'arborescence.
    #[arg(long)]
    per_file: bool,

    /// Déni plausible : sortie indiscernable d'octets aléatoires
    /// (aucun magic ni métadonnée lisible ; détecté automatiquement au déchiffrement)
    #[arg(long)]
    deniable: bool,

    /// Supprimer le fichier source après chiffrement réussi
    #[arg(long, short = 's')]
    shred: bool,

    /// Mémoire Argon2id en Kio [défaut : 262144 = 256 Mio ; 1048576 = 1 Gio en mode paranoïaque]
    #[arg(long, value_name = "KIO")]
    argon2_memory: Option<u32>,

    /// Itérations Argon2id [défaut : 4 ; 8 en mode paranoïaque]
    #[arg(long, value_name = "N")]
    argon2_iter: Option<u32>,
}

// ── decrypt ───────────────────────────────────────────────────────────────────

#[derive(Args)]
struct DecryptArgs {
    /// Fichier chiffré (.crypt)
    input: PathBuf,

    /// Fichier de sortie [défaut : <input> sans le suffixe .crypt]
    output: Option<PathBuf>,

    /// Mot de passe (si absent : saisie interactive masquée)
    #[arg(short, long)]
    password: Option<String>,

    /// Keyfile(s) utilisés au chiffrement
    #[arg(short, long = "keyfile", value_name = "FILE")]
    keyfiles: Vec<PathBuf>,

    /// L'ordre des keyfiles était significatif
    #[arg(long)]
    keyfile_ordered: bool,

    /// Supprimer le fichier chiffré après déchiffrement réussi
    #[arg(long, short = 's')]
    shred: bool,
}

// ── shred ─────────────────────────────────────────────────────────────────────

#[derive(Args)]
struct ShredArgs {
    /// Fichier(s) à supprimer de façon sécurisée
    #[arg(required = true)]
    files: Vec<PathBuf>,

    /// Chiffrement paranoïaque avant suppression :
    /// AES-256-GCM ⊕ XChaCha20-Poly1305 avec clé aléatoire non mémorisée
    /// (déchiffrement impossible), puis suppression sécurisée du plaintext et du ciphertext.
    #[arg(long, short = 'c')]
    crypto: bool,
}

// ─── main ─────────────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    if std::env::args_os().len() == 1 {
        Cli::command().print_help()?;
        println!();
        return Ok(());
    }
    let cli = Cli::parse();
    match cli.command {
        Commands::Encrypt(args) => cmd_encrypt(args),
        Commands::Decrypt(args) => cmd_decrypt(args),
        Commands::Shred(args)   => cmd_shred(args),
    }
}

// ─── commandes ────────────────────────────────────────────────────────────────

fn cmd_encrypt(args: EncryptArgs) -> Result<()> {
    let password = read_password_confirm(args.password.as_deref())?;

    anyhow::ensure!(!(args.pad && args.deniable), "--pad et --deniable sont incompatibles");

    if args.deniable {
        eprintln!(
            "ℹ  Mode déniable : pensez à donner un nom neutre au fichier de sortie — \
             l'extension .crypt trahirait sa nature."
        );
    }

    let mut flags = Flags::empty();
    if args.paranoid         { flags |= Flags::PARANOID; }
    if args.reed_solomon     { flags |= Flags::REED_SOLOMON; }
    if args.compress         { flags |= Flags::COMPRESSED; }
    if args.pad              { flags |= Flags::PADDED; }
    if !args.keyfiles.is_empty() { flags |= Flags::KEYFILE; }
    if args.keyfile_ordered  { flags |= Flags::KEYFILE_ORDERED; }

    // Le mode paranoïaque renforce aussi la KDF (1 Gio / 8 passes),
    // sauf si l'utilisateur a fourni ses propres valeurs.
    let base_kdf = if args.paranoid { KdfParams::paranoid() } else { KdfParams::standard() };
    let kdf_params = KdfParams {
        memory_kib:  args.argon2_memory.unwrap_or(base_kdf.memory_kib),
        iterations:  args.argon2_iter.unwrap_or(base_kdf.iterations),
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

        println!("{} fichier(s) à chiffrer…", files.len());

        for entry in &files {
            let path = entry.path();
            let mut out = path.as_os_str().to_owned();
            out.push(".crypt");
            let output = PathBuf::from(out);

            let config = EncryptConfig {
                password: Zeroizing::new(password.as_bytes().to_vec()),
                keyfiles: args.keyfiles.clone(),
                keyfile_ordered: args.keyfile_ordered,
                flags,
                kdf_params: kdf_params.clone(),
                comment: args.comment.clone().unwrap_or_default(),
                deniable: args.deniable,
            };

            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let label = path.file_name().unwrap_or_default().to_string_lossy();
            let pb = progress::encrypt_bar(&label, size);
            cryptfile::pipeline::encrypt::encrypt(path, &output, &config, Some(&pb))?;
            pb.finish_with_message(format!("✓ {label}.crypt"));
            if args.shred {
                cryptfile::util::secure_delete(path)?;
            }
        }

        println!("✓ {} fichier(s) chiffré(s) dans {}", files.len(), args.input.display());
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
        };

        let label = args.input.file_name().unwrap_or_default().to_string_lossy();
        let pb = progress::encrypt_bar(&label, total_bytes);
        cryptfile::pipeline::encrypt_dir(&args.input, &output, &config, Some(&pb))?;
        pb.finish_with_message(format!("✓ Dossier chiffré → {}", output.display()));

        if args.shred {
            shred_dir(&args.input)?;
        }
    } else {
        let output = args.output.unwrap_or_else(|| default_encrypt_output(&args.input));

        let config = EncryptConfig {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            keyfiles: args.keyfiles,
            keyfile_ordered: args.keyfile_ordered,
            flags,
            kdf_params,
            comment: args.comment.unwrap_or_default(),
            deniable: args.deniable,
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
            cryptfile::util::secure_delete(&args.input)?;
        }
    }

    Ok(())
}

fn cmd_decrypt(args: DecryptArgs) -> Result<()> {
    let password = read_password_simple(args.password.as_deref())?;

    if args.input.is_dir() {
        // Déchiffrement de chaque .crypt dans le dossier
        let files: Vec<_> = walkdir::WalkDir::new(&args.input)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().to_string_lossy().ends_with(".crypt"))
            .collect();

        println!("{} fichier(s) à déchiffrer…", files.len());

        for entry in &files {
            let path = entry.path();
            let name = path.as_os_str().to_string_lossy();
            let output = PathBuf::from(name.strip_suffix(".crypt").unwrap().to_string());

            let config = DecryptConfig {
                password: Zeroizing::new(password.as_bytes().to_vec()),
                keyfiles: args.keyfiles.clone(),
                keyfile_ordered: args.keyfile_ordered,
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
                shred_single(path)?;
            }
        }

        println!("✓ {} fichier(s) déchiffré(s) dans {}", files.len(), args.input.display());
    } else {
        let output = args.output.unwrap_or_else(|| default_decrypt_output(&args.input));

        let config = DecryptConfig {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            keyfiles: args.keyfiles,
            keyfile_ordered: args.keyfile_ordered,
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
            shred_single(&args.input)?;
        }
    }

    Ok(())
}

fn cmd_shred(args: ShredArgs) -> Result<()> {
    for path in &args.files {
        if args.crypto {
            crypto_shred_single(path)?;
        } else {
            shred_single(path)?;
        }
    }
    Ok(())
}

// ─── helpers ──────────────────────────────────────────────────────────────────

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

fn shred_single(path: &Path) -> Result<()> {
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

/// `file.txt` → `file.txt.crypt`
fn default_encrypt_output(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_owned();
    s.push(".crypt");
    PathBuf::from(s)
}

/// `dossier` (ou `dossier/`) → `dossier.crypt`, à côté du dossier.
fn default_dir_output(dir: &Path) -> PathBuf {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    dir.with_file_name(format!("{name}.crypt"))
}

/// Refuse un fichier de sortie situé dans le dossier à archiver :
/// le tar tenterait d'inclure sa propre sortie en cours d'écriture.
fn ensure_output_outside_dir(dir: &Path, output: &Path) -> Result<()> {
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

/// Supprime de façon sécurisée chaque fichier du dossier, puis le dossier lui-même.
fn shred_dir(dir: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            shred_single(entry.path())?;
        }
    }
    std::fs::remove_dir_all(dir)
        .with_context(|| format!("Suppression du dossier : {}", dir.display()))?;
    println!("✓ Dossier source supprimé : {}", dir.display());
    Ok(())
}

/// `file.txt.crypt` → `file.txt`  |  `file.crypt` → `file`  |  `other` → `other.dec`
fn default_decrypt_output(input: &Path) -> PathBuf {
    let name = input.as_os_str().to_string_lossy();
    if let Some(stripped) = name.strip_suffix(".crypt") {
        PathBuf::from(stripped.to_string())
    } else {
        input.with_extension("dec")
    }
}

/// Saisie du mot de passe avec double confirmation (chiffrement).
///
/// Le mot de passe est zéroïsé en mémoire à la libération.
fn read_password_confirm(flag: Option<&str>) -> Result<Zeroizing<String>> {
    if let Some(p) = flag {
        warn_password_flag();
        return Ok(Zeroizing::new(p.to_string()));
    }
    let p1 = Zeroizing::new(
        rpassword::prompt_password("Mot de passe : ").context("Saisie du mot de passe")?,
    );
    let p2 = Zeroizing::new(
        rpassword::prompt_password("Confirmer    : ").context("Saisie de la confirmation")?,
    );
    anyhow::ensure!(*p1 == *p2, "Les mots de passe ne correspondent pas.");
    Ok(p1)
}

/// Saisie du mot de passe sans confirmation (déchiffrement).
fn read_password_simple(flag: Option<&str>) -> Result<Zeroizing<String>> {
    if let Some(p) = flag {
        warn_password_flag();
        return Ok(Zeroizing::new(p.to_string()));
    }
    Ok(Zeroizing::new(
        rpassword::prompt_password("Mot de passe : ").context("Saisie du mot de passe")?,
    ))
}

/// Avertit que `--password` expose le mot de passe hors du programme.
fn warn_password_flag() {
    eprintln!(
        "⚠  --password expose le mot de passe dans l'historique du shell et la liste \
         des processus. Préférez la saisie interactive."
    );
}
