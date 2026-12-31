//! Barres de progression indicatif pré-configurées.
//!
//! Chaque constructeur retourne une [`ProgressBar`] prête à l'emploi,
//! avec spinner animé, throughput en MB/s et estimation ETA.
//!
//! ## Utilisation typique (CLI)
//!
//! ```rust,ignore
//! let pb = progress::encrypt_bar("archive.tar", input_size);
//! pipeline::encrypt(&input, &output, &config, Some(&pb))?;
//! pb.finish_with_message("✓ Chiffré");
//! ```

use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};

use crate::util::secure_delete::OVERWRITE_PASSES;

// ─── Intervalle de mise à jour du spinner ────────────────────────────────────

const TICK: Duration = Duration::from_millis(80);

// ─── Style commun ────────────────────────────────────────────────────────────

/// Construit le style partagé par toutes les barres.
fn base_style() -> ProgressStyle {
    ProgressStyle::with_template(
        "{spinner:.green} {msg:.bold.cyan} [{wide_bar:.cyan/blue}] \
         {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
    )
    // Modèle constant, vérifié par les tests.
    .expect("modèle de barre valide")
    .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✓"])
    .progress_chars("█▓░")
}

fn make_bar(msg: impl Into<String>, total: u64) -> ProgressBar {
    let pb = ProgressBar::new(total);
    pb.set_style(base_style());
    pb.set_message(msg.into());
    pb.enable_steady_tick(TICK);
    pb
}

// ─── Constructeurs publics ────────────────────────────────────────────────────

/// Barre pour le chiffrement d'un fichier.
///
/// `total_bytes` = taille du plaintext d'entrée (avant compression si activée).
pub fn encrypt_bar(file_name: &str, total_bytes: u64) -> ProgressBar {
    make_bar(format!("Chiffrement   {file_name}"), total_bytes)
}

/// Barre pour le déchiffrement d'un fichier.
///
/// `total_bytes` = taille de la section ciphertext (fichier − header − 32 bytes).
pub fn decrypt_bar(file_name: &str, total_bytes: u64) -> ProgressBar {
    make_bar(format!("Déchiffrement {file_name}"), total_bytes)
}

/// Barre pour la suppression sécurisée.
///
/// Le total est `file_size × OVERWRITE_PASSES` (1 passe aléatoire).
pub fn shred_bar(file_name: &str, file_size: u64) -> ProgressBar {
    make_bar(
        format!("Suppression   {file_name}"),
        file_size * OVERWRITE_PASSES as u64,
    )
}

/// Barre indéterminée (spinner seul) pour les opérations dont la durée est inconnue.
///
/// Exemple : dérivation Argon2id en attente avant la barre principale.
pub fn spinner(msg: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.yellow} {msg}")
            // Modèle constant, vérifié par les tests.
            .expect("modèle de barre valide")
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✓"]),
    );
    pb.set_message(msg.to_string());
    pb.enable_steady_tick(TICK);
    pb
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_bar_has_correct_total() {
        let pb = encrypt_bar("test.bin", 1_000_000);
        assert_eq!(pb.length(), Some(1_000_000));
    }

    #[test]
    fn decrypt_bar_has_correct_total() {
        let pb = decrypt_bar("enc.crypt", 500_000);
        assert_eq!(pb.length(), Some(500_000));
    }

    #[test]
    fn shred_bar_total_matches_overwrite_passes_constant() {
        // OVERWRITE_PASSES == 1 (une seule passe — voir doc de secure_delete).
        let file_size = 1_000_000u64;
        let pb = shred_bar("secret.txt", file_size);
        assert_eq!(pb.length(), Some(file_size * OVERWRITE_PASSES as u64));
    }

    #[test]
    fn bars_can_be_incremented() {
        let pb = encrypt_bar("test.bin", 1024);
        pb.inc(512);
        assert_eq!(pb.position(), 512);
        pb.inc(512);
        assert_eq!(pb.position(), 1024);
        pb.finish_and_clear();
    }

    #[test]
    fn spinner_can_be_created_and_finished() {
        let pb = spinner("Dérivation Argon2id…");
        pb.finish_with_message("✓ Clé dérivée");
    }

    #[test]
    fn shred_bar_progress_tracks_correctly() {
        // Simule la passe unique sur un fichier de 100 bytes.
        let file_size = 100u64;
        let pb = shred_bar("test.bin", file_size);

        pb.inc(file_size);
        assert_eq!(pb.position(), 100);
        // Total atteint après une seule passe.
        assert_eq!(pb.position(), pb.length().unwrap());
        pb.finish_and_clear();
    }
}
