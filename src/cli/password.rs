//! Saisie du mot de passe.

use anyhow::{Context, Result};
use zeroize::Zeroizing;

/// Saisie du mot de passe avec double confirmation (chiffrement).
///
/// Le mot de passe est zéroïsé en mémoire à la libération.
pub fn read_password_confirm(flag: Option<&str>) -> Result<Zeroizing<String>> {
    if let Some(p) = flag {
        warn_password_flag();
        anyhow::ensure!(!p.is_empty(), "Le mot de passe ne peut pas être vide.");
        return Ok(Zeroizing::new(p.to_string()));
    }
    let p1 = Zeroizing::new(
        rpassword::prompt_password("Mot de passe : ").context("Saisie du mot de passe")?,
    );
    anyhow::ensure!(!p1.is_empty(), "Le mot de passe ne peut pas être vide.");
    let p2 = Zeroizing::new(
        rpassword::prompt_password("Confirmer    : ").context("Saisie de la confirmation")?,
    );
    anyhow::ensure!(*p1 == *p2, "Les mots de passe ne correspondent pas.");
    Ok(p1)
}

/// Saisie du mot de passe sans confirmation (déchiffrement).
pub fn read_password_simple(flag: Option<&str>) -> Result<Zeroizing<String>> {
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
