//! Définition des commandes et options.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "cryptfile",
    version,
    about = "Chiffrement de fichiers — XChaCha20-Poly1305 + Argon2id",
    long_about = None,
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Chiffrer un fichier
    Encrypt(EncryptArgs),
    /// Déchiffrer un fichier
    Decrypt(DecryptArgs),
    /// Supprimer un ou plusieurs fichiers de façon sécurisée
    Shred(ShredArgs),
}

// ── encrypt ───────────────────────────────────────────────────────────────────

#[derive(Args)]
pub struct EncryptArgs {
    /// Fichier source à chiffrer
    pub input: PathBuf,

    /// Fichier de sortie [défaut : <input>.crypt]
    pub output: Option<PathBuf>,

    /// Mot de passe (si absent : saisie interactive masquée)
    #[arg(short, long)]
    pub password: Option<String>,

    /// Keyfile(s) à intégrer dans la clé (répétable)
    #[arg(short, long = "keyfile", value_name = "FILE")]
    pub keyfiles: Vec<PathBuf>,

    /// L'ordre des keyfiles est significatif
    #[arg(long)]
    pub keyfile_ordered: bool,

    /// Mode paranoïaque : AES-256-GCM ⊕ XChaCha20-Poly1305 en cascade
    #[arg(long, short = 'P')]
    pub paranoid: bool,

    /// Reed-Solomon : correction d'erreurs sur le ciphertext
    #[arg(long, short = 'r')]
    pub reed_solomon: bool,

    /// Comprimer avec gzip avant chiffrement.
    /// ⚠ La taille du fichier chiffré révèle la compressibilité du contenu
    /// (fuite par la taille) — à éviter sur des données à structure secrète.
    #[arg(long, short = 'z')]
    pub compress: bool,

    /// Masquer la taille réelle : padding aléatoire (schéma Padmé) après le
    /// chiffrement. Incompatible avec --deniable.
    #[arg(long)]
    pub pad: bool,

    /// Commentaire en clair stocké dans l'en-tête
    #[arg(long, value_name = "TEXTE")]
    pub comment: Option<String>,

    /// Pour un dossier : chiffrer chaque fichier individuellement au lieu
    /// d'une archive unique. ⚠ Révèle les noms, tailles et l'arborescence.
    #[arg(long)]
    pub per_file: bool,

    /// Déni plausible : sortie indiscernable d'octets aléatoires
    /// (aucun magic ni métadonnée lisible ; détecté automatiquement au déchiffrement)
    #[arg(long)]
    pub deniable: bool,

    /// Remplacer la sortie si elle existe déjà
    #[arg(long, short = 'f')]
    pub force: bool,

    /// Supprimer la source, après avoir vérifié que le fichier chiffré la restitue
    #[arg(long, short = 's')]
    pub shred: bool,

    /// Mémoire Argon2id en Kio [défaut : 262144 = 256 Mio ; 1048576 = 1 Gio en mode paranoïaque]
    #[arg(long, value_name = "KIO")]
    pub argon2_memory: Option<u32>,

    /// Itérations Argon2id [défaut : 4 ; 8 en mode paranoïaque]
    #[arg(long, value_name = "N")]
    pub argon2_iter: Option<u32>,
}

// ── decrypt ───────────────────────────────────────────────────────────────────

#[derive(Args)]
pub struct DecryptArgs {
    /// Fichier chiffré (.crypt)
    pub input: PathBuf,

    /// Fichier de sortie [défaut : <input> sans le suffixe .crypt]
    pub output: Option<PathBuf>,

    /// Mot de passe (si absent : saisie interactive masquée)
    #[arg(short, long)]
    pub password: Option<String>,

    /// Keyfile(s) utilisés au chiffrement
    #[arg(short, long = "keyfile", value_name = "FILE")]
    pub keyfiles: Vec<PathBuf>,

    /// L'ordre des keyfiles était significatif
    #[arg(long)]
    pub keyfile_ordered: bool,

    /// Remplacer la sortie si elle existe déjà
    #[arg(long, short = 'f')]
    pub force: bool,

    /// Supprimer le fichier chiffré après déchiffrement réussi
    #[arg(long, short = 's')]
    pub shred: bool,
}

// ── shred ─────────────────────────────────────────────────────────────────────

#[derive(Args)]
pub struct ShredArgs {
    /// Fichier(s) à supprimer de façon sécurisée
    #[arg(required = true)]
    pub files: Vec<PathBuf>,

    /// Chiffrement paranoïaque avant suppression :
    /// AES-256-GCM ⊕ XChaCha20-Poly1305 avec clé aléatoire non mémorisée
    /// (déchiffrement impossible), puis suppression sécurisée du plaintext et du ciphertext.
    #[arg(long, short = 'c')]
    pub crypto: bool,
}
