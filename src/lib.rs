//! Chiffrement de fichiers et de dossiers par mot de passe.
//!
//! Les algorithmes et le format sont décrits dans `technologie.md`, les menaces
//! prises en compte dans `modele-de-menace.md`.

// Interdit hors des tests : une donnée lue ne doit jamais faire planter.
#![cfg_attr(not(test), warn(clippy::unwrap_used))]
#![warn(missing_docs)]

/// Chiffrement, dérivation de clé, keyfiles et protection des secrets.
pub mod crypto;
/// En-tête des fichiers et correction d'erreurs Reed-Solomon.
pub mod format;
/// Chiffrement, déchiffrement et vérification de fichiers complets.
pub mod pipeline;
/// Suppression de fichiers, synchronisation et progression.
pub mod util;
