//! Générateur de mot de passe.

use eframe::egui;
use rand::seq::SliceRandom;
use zeroize::Zeroizing;

use crate::app::App;
use crate::options::warning;

/// Réglages du générateur, et dernier mot de passe proposé.
pub(super) struct Generator {
    pub(super) len: u8,
    pub(super) symbols: bool,
    pub(super) password: Option<Zeroizing<String>>,
}

impl Default for Generator {
    fn default() -> Self {
        Self {
            len: 20,
            symbols: true,
            password: None,
        }
    }
}

impl App {
    pub(super) fn ui_generator(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("🎲  Proposer un mot de passe solide")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(4.0);

                // Longueur
                ui.horizontal(|ui| {
                    ui.label("Longueur :");
                    ui.add(
                        egui::Slider::new(&mut self.generator.len, 12..=99).suffix(" caractères"),
                    );
                });

                // Options du charset
                ui.checkbox(
                    &mut self.generator.symbols,
                    "Inclure des symboles  (!@#$%^&*…)",
                );

                // Indicateur de force
                let entropy = password_entropy(self.generator.len, self.generator.symbols);
                let (strength_label, strength_color) = strength_label(entropy);
                ui.horizontal(|ui| {
                    ui.label(format!("Entropie : ~{entropy:.0} bits"));
                    ui.colored_label(strength_color, strength_label);
                });

                ui.add_space(4.0);

                // Bouton générer
                if ui.button("🎲  Générer").clicked() {
                    let pwd = generate_password(self.generator.len, self.generator.symbols);
                    self.password.clone_from(&pwd);
                    self.password_confirm.clone_from(&pwd);
                    self.show_password = true;
                    self.generator.password = Some(pwd);
                }

                self.ui_generated(ui);
            });
    }

    /// Mot de passe généré, avec un bouton pour le copier.
    pub(super) fn ui_generated(&self, ui: &mut egui::Ui) {
        let Some(password) = &self.generator.password else {
            return;
        };
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut password.as_str())
                    .font(egui::TextStyle::Monospace)
                    .desired_width(280.0)
                    .interactive(false),
            );
            if ui.button("📋  Copier").clicked() {
                ui.copy_text(password.to_string());
            }
        });
        warning(ui, "⚠  Notez-le maintenant : cryptfile ne le garde pas.");
    }
}

/// Génère un mot de passe cryptographiquement sûr via `OsRng`.
///
/// `choose` tire chaque caractère avec la même probabilité.
fn generate_password(len: u8, symbols: bool) -> Zeroizing<String> {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"0123456789";
    const SYMS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.?";

    let charset: Vec<u8> = if symbols {
        [LETTERS, DIGITS, SYMS].concat()
    } else {
        [LETTERS, DIGITS].concat()
    };

    // Capacité exacte : un agrandissement laisserait une copie partielle.
    let mut password = Zeroizing::new(String::with_capacity(len.into()));
    for _ in 0..len {
        // Jamais vide : `choose` donne toujours un caractère.
        password.extend(
            charset
                .choose(&mut rand::rngs::OsRng)
                .map(|&c| char::from(c)),
        );
    }
    password
}

/// Entropie en bits : `len × log₂(charset_size)`.
fn password_entropy(len: u8, symbols: bool) -> f64 {
    let charset_size = if symbols { 86.0f64 } else { 62.0f64 };
    f64::from(len) * charset_size.log2()
}

/// Label de force + couleur associée.
fn strength_label(entropy: f64) -> (&'static str, egui::Color32) {
    if entropy < 50.0 {
        ("Faible", egui::Color32::from_rgb(220, 60, 60))
    } else if entropy < 70.0 {
        ("Moyen", egui::Color32::from_rgb(220, 140, 40))
    } else if entropy < 100.0 {
        ("Fort", egui::Color32::from_rgb(200, 200, 40))
    } else {
        ("Très fort", egui::Color32::from_rgb(80, 200, 80))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_password_is_wiped_and_never_reallocated() {
        for (len, symbols) in [(12, false), (99, true)] {
            // Le type impose l'effacement à la libération.
            let password: Zeroizing<String> = generate_password(len, symbols);
            let expected = usize::from(len);
            assert_eq!((password.len(), password.capacity()), (expected, expected));
            assert!(symbols || password.chars().all(|c| c.is_ascii_alphanumeric()));
            assert_ne!(password, generate_password(len, symbols));
        }
    }

    #[test]
    fn every_character_can_be_drawn() {
        let mut drawn = std::collections::HashSet::new();
        // 86 caractères possibles : en oublier un en 9 900 tirages est impossible
        // en pratique (moins d'une chance sur 10^47).
        for _ in 0..100 {
            drawn.extend(generate_password(99, true).chars());
        }
        assert_eq!(drawn.len(), 86);
    }

    #[test]
    fn strength_changes_at_the_expected_thresholds() {
        for (entropy, expected) in [
            (0.0, "Faible"),
            (49.9, "Faible"),
            (50.0, "Moyen"),
            (69.9, "Moyen"),
            (70.0, "Fort"),
            (99.9, "Fort"),
            (100.0, "Très fort"),
        ] {
            assert_eq!(strength_label(entropy).0, expected, "{entropy}");
        }
    }
}
