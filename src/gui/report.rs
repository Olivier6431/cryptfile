//! Résultat d'une opération.

use eframe::egui;

use crate::app::{Action, App, Report};
use crate::options::hint;

const SUCCESS: egui::Color32 = egui::Color32::from_rgb(40, 150, 70);
const ERROR: egui::Color32 = egui::Color32::from_rgb(215, 60, 60);

impl App {
    /// Bilan d'une opération annulée, ou dont une partie a échoué.
    pub(super) fn ui_report(&self, ui: &mut egui::Ui, report: &Report) {
        if report.is_success() {
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("bilan")
            .max_height(170.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for message in &report.failed {
                    ui.colored_label(ERROR, format!("⚠  {message}"));
                }
                for message in &report.done {
                    ui.colored_label(SUCCESS, format!("✔  {message}"));
                }
            });
        if report.skipped > 0 {
            let count = report.skipped;
            ui.label(format!("Annulé : {count} élément(s) non traité(s)."));
        }
        if !report.done.is_empty() {
            ui.label("Les éléments réussis ont été retirés de la liste.");
            if self.action == Action::Encrypt {
                self.ui_generated(ui);
            }
        }
        ui.add_space(10.0);
    }

    pub(super) fn ui_done(&mut self, ui: &mut egui::Ui, messages: &[String]) {
        let title = match (messages, self.action) {
            ([message], _) => message.clone(),
            (_, Action::Encrypt) => format!("{} éléments chiffrés", messages.len()),
            (_, Action::Decrypt) => format!("{} éléments déchiffrés", messages.len()),
            (_, Action::Shred) => format!("{} éléments supprimés", messages.len()),
        };
        ui.label(
            egui::RichText::new(format!("✔  {title}"))
                .size(17.0)
                .color(SUCCESS),
        );
        if messages.len() > 1 {
            egui::ScrollArea::vertical()
                .id_salt("resultats")
                .max_height(220.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for message in messages {
                        ui.label(message);
                    }
                });
        }
        // Affiché seulement si tout se trouve au même endroit.
        if let Some(folder) = self.selection.common_folder() {
            ui.add_space(6.0);
            ui.label(format!("Dans : {}", folder.display()));
        }
        if self.action == Action::Encrypt {
            ui.add_space(10.0);
            self.ui_generated(ui);
            hint(
                ui,
                "Gardez bien le mot de passe : sans lui, le contenu est perdu.",
            );
            if !self.options.keyfiles.is_empty() {
                hint(ui, "Gardez aussi une copie du fichier-clé.");
            }
        }
        ui.add_space(14.0);
        if ui.button("Traiter d'autres fichiers").clicked() {
            self.reset();
        }
    }
}
