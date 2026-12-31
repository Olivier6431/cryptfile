//! Zone de dépôt, options et résultat.

use eframe::egui;

use crate::app::{Action, App};

impl App {
    pub(super) fn ui_drop_zone(&self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let width = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 100.0), egui::Sense::hover());

        let bg = if hovering {
            egui::Color32::from_rgb(15, 35, 65)
        } else {
            egui::Color32::from_gray(22)
        };
        let border_color = if hovering {
            egui::Color32::from_rgb(80, 160, 255)
        } else {
            egui::Color32::from_gray(65)
        };

        ui.painter().rect_filled(rect, 10.0, bg);
        ui.painter().rect_stroke(
            rect,
            10.0,
            egui::Stroke::new(1.5, border_color),
            egui::StrokeKind::Middle,
        );

        let (text, color) = match &self.file {
            Some(p) => {
                let icon = if p.is_dir() { "📁" } else { "📄" };
                let name = p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                (format!("{icon}  {name}"), egui::Color32::WHITE)
            }
            None => (
                "📂   Glissez un fichier ou un dossier ici".to_owned(),
                egui::Color32::from_gray(130),
            ),
        };
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            text,
            egui::FontId::proportional(16.0),
            color,
        );
    }

    pub(super) fn ui_controls(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Action
        ui.horizontal(|ui| {
            ui.label("Action :");
            ui.radio_value(&mut self.action, Action::Encrypt, "Chiffrer");
            ui.radio_value(&mut self.action, Action::Decrypt, "Déchiffrer");
            ui.radio_value(&mut self.action, Action::Shred, "Supprimer");
        });
        ui.add_space(8.0);

        // Mot de passe (pas nécessaire pour la suppression)
        if self.action != Action::Shred {
            ui.horizontal(|ui| {
                ui.label("Mot de passe :");
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show_password)
                        .desired_width(210.0),
                );
                let eye = if self.show_password { "🙈" } else { "👁" };
                if ui.small_button(eye).clicked() {
                    self.show_password = !self.show_password;
                }
            });

            if self.action == Action::Encrypt {
                ui.horizontal(|ui| {
                    ui.label("Confirmer    :");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.password_confirm)
                            .password(!self.show_password)
                            .desired_width(210.0),
                    );
                });
                let mismatch =
                    !self.password_confirm.is_empty() && self.password != self.password_confirm;
                if mismatch {
                    ui.colored_label(
                        egui::Color32::from_rgb(255, 90, 90),
                        "⚠  Les mots de passe ne correspondent pas",
                    );
                }
            }
        }

        // ── Générateur (mode chiffrement seulement) ───────────────────────────
        if self.action == Action::Encrypt {
            ui.add_space(8.0);
            self.ui_generator(ui, ctx);
        }

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);

        // Options
        if self.action == Action::Encrypt {
            ui.checkbox(&mut self.compress, "Compression gzip");
            ui.checkbox(
                &mut self.reed_solomon,
                "Reed-Solomon  (correction d'erreurs)",
            );
            ui.checkbox(
                &mut self.paranoid,
                "Mode paranoïaque  (AES-256-GCM + XChaCha20)",
            );
            ui.checkbox(
                &mut self.shred_after,
                "Supprimer l'original après chiffrement",
            );
            if self.shred_after {
                ui.add_space(2.0);
                ui.colored_label(
                    egui::Color32::from_rgb(255, 180, 50),
                    "⚠  Sans le mot de passe, le contenu sera irrécupérable.",
                );
            }
        } else if self.action == Action::Decrypt {
            ui.checkbox(
                &mut self.shred_after,
                "Supprimer le fichier .crypt après déchiffrement",
            );
        } else {
            // Action::Shred
            ui.checkbox(
                &mut self.crypto_shred,
                "Suppression crypto-sécurisée  (chiffrement paranoïaque + destruction)",
            );
            ui.add_space(2.0);
            if self.crypto_shred {
                ui.colored_label(
                    egui::Color32::from_rgb(255, 180, 50),
                    "⚠  Chiffrement AES-256-GCM + XChaCha20 avec clé aléatoire non mémorisée,\n\
                     puis suppression définitive. Opération irréversible.",
                );
            } else {
                ui.colored_label(
                    egui::Color32::from_gray(160),
                    "ℹ  Écrasement aléatoire + suppression définitive.",
                );
            }
        }
        ui.add_space(12.0);

        // Barre de progression ou bouton
        if let Some(w) = &self.worker {
            let pos = w.pb.position();
            let total = w.pb.length().unwrap_or(1).max(1);
            ui.add(
                egui::ProgressBar::new(pos as f32 / total as f32)
                    .animate(true)
                    .show_percentage()
                    .desired_width(ui.available_width()),
            );
        } else {
            let ok = match self.action {
                Action::Shred => true,
                Action::Decrypt => !self.password.is_empty(),
                Action::Encrypt => {
                    !self.password.is_empty() && self.password == self.password_confirm
                }
            };
            let label = match self.action {
                Action::Encrypt => "  Chiffrer  ",
                Action::Decrypt => "  Déchiffrer  ",
                Action::Shred => "  Supprimer définitivement  ",
            };
            if ui
                .add_enabled(ok, egui::Button::new(egui::RichText::new(label).size(15.0)))
                .clicked()
            {
                self.request_launch();
            }
        }

        // Résultat
        if let Some(s) = &self.status {
            ui.add_space(10.0);
            match s {
                Ok(msg) => {
                    ui.colored_label(egui::Color32::from_rgb(100, 220, 100), msg);
                }
                Err(msg) => {
                    ui.colored_label(egui::Color32::from_rgb(255, 90, 90), msg);
                }
            }
        }
    }
}
