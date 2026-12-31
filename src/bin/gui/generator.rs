//! Générateur de mot de passe.

use eframe::egui;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::app::App;

impl App {
    pub(super) fn ui_generator(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::CollapsingHeader::new("🎲  Générateur de mot de passe")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(4.0);

                // Longueur
                ui.horizontal(|ui| {
                    ui.label("Longueur :");
                    ui.add(egui::Slider::new(&mut self.gen_len, 12..=99).suffix(" caractères"));
                });

                // Options du charset
                ui.checkbox(&mut self.gen_symbols, "Inclure des symboles  (!@#$%^&*…)");

                // Indicateur de force
                let entropy = password_entropy(self.gen_len, self.gen_symbols);
                let (strength_label, strength_color) = strength_label(entropy);
                ui.horizontal(|ui| {
                    ui.label(format!("Entropie : ~{entropy:.0} bits"));
                    ui.colored_label(strength_color, strength_label);
                });

                ui.add_space(4.0);

                // Bouton générer
                if ui.button("🎲  Générer").clicked() {
                    let pwd = generate_password(self.gen_len, self.gen_symbols);
                    self.password = pwd.clone();
                    self.password_confirm = pwd.clone();
                    self.show_password = true;
                    self.generated_password = Some(pwd);
                }

                // Affichage du mot de passe généré + bouton copier
                if let Some(pwd) = &self.generated_password {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut pwd.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(280.0)
                                .interactive(false),
                        );
                        if ui.button("📋  Copier").clicked() {
                            ctx.copy_text(pwd.to_string());
                        }
                    });
                    ui.colored_label(
                        egui::Color32::from_gray(140),
                        "↑ Notez ce mot de passe — il ne sera pas stocké.",
                    );
                }
            });
    }
}

/// Génère un mot de passe cryptographiquement sûr via OsRng.
///
/// Utilise 2 octets par caractère (u16 % charset_size) pour minimiser
/// le biais modulaire (< 0.004 % avec des charsets de ≤ 100 chars).
fn generate_password(len: usize, symbols: bool) -> Zeroizing<String> {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"0123456789";
    const SYMS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.?";

    let charset: Vec<u8> = if symbols {
        [LETTERS, DIGITS, SYMS].concat()
    } else {
        [LETTERS, DIGITS].concat()
    };

    let mut rng = rand::rngs::OsRng;
    let mut buf = Zeroizing::new(vec![0u8; len * 2]);
    rng.fill_bytes(&mut buf);

    // Capacité exacte : un agrandissement laisserait une copie partielle.
    let mut password = Zeroizing::new(String::with_capacity(len));
    for b in buf.chunks_exact(2) {
        password.push(charset[u16::from_le_bytes([b[0], b[1]]) as usize % charset.len()] as char);
    }
    password
}

/// Entropie en bits : `len × log₂(charset_size)`.
fn password_entropy(len: usize, symbols: bool) -> f64 {
    let charset_size = if symbols { 86.0f64 } else { 62.0f64 };
    len as f64 * charset_size.log2()
}

/// Label de force + couleur associée.
fn strength_label(entropy: f64) -> (&'static str, egui::Color32) {
    match entropy as u32 {
        0..=49 => ("Faible", egui::Color32::from_rgb(220, 60, 60)),
        50..=69 => ("Moyen", egui::Color32::from_rgb(220, 140, 40)),
        70..=99 => ("Fort", egui::Color32::from_rgb(200, 200, 40)),
        _ => ("Très fort", egui::Color32::from_rgb(80, 200, 80)),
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
            assert_eq!((password.len(), password.capacity()), (len, len));
            assert!(symbols || password.chars().all(|c| c.is_ascii_alphanumeric()));
            assert_ne!(password, generate_password(len, symbols));
        }
    }
}
