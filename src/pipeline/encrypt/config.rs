//! Configuration du chiffrement.

use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::crypto::kdf::KdfParams;
use crate::format::header::Flags;
use crate::util::Cancel;

/// Paramètres d'un chiffrement.
#[derive(Clone)]
pub struct EncryptConfig {
    /// Mot de passe, zéroïsé automatiquement à la libération.
    pub password: Zeroizing<Vec<u8>>,
    /// Chemins des keyfiles à mixer dans la clé maître.
    pub keyfiles: Vec<PathBuf>,
    /// Si `true`, l'ordre des keyfiles est significatif pour le hash.
    pub keyfile_ordered: bool,
    /// Options à activer et à enregistrer dans l'en-tête.
    pub flags: Flags,
    /// Réglages Argon2id.
    pub kdf_params: KdfParams,
    /// Commentaire en clair stocké dans l'en-tête (peut être vide).
    pub comment: String,
    /// Déni plausible : enveloppe le fichier entier (en-tête compris) dans un
    /// flux XChaCha20 → sortie indiscernable d'octets aléatoires.
    pub deniable: bool,
    /// Remplace une sortie existante au lieu de la refuser.
    pub overwrite: bool,
    /// Permet d'arrêter l'opération.
    pub cancel: Cancel,
}

impl Default for EncryptConfig {
    fn default() -> Self {
        Self {
            password: Zeroizing::new(Vec::new()),
            keyfiles: Vec::new(),
            keyfile_ordered: false,
            flags: Flags::empty(),
            kdf_params: KdfParams::standard(),
            comment: String::new(),
            deniable: false,
            overwrite: false,
            cancel: Cancel::default(),
        }
    }
}
