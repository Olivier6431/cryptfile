//! Résultat d'une opération.

use std::path::PathBuf;

use eframe::egui;

use crate::app::{Action, App, Report};
use crate::options::{hint, warning};
use crate::section::section;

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
                    let (icon, color) = mark(ui, report.damaged.contains(message));
                    ui.colored_label(color, format!("{icon}  {message}"));
                }
            });
        ui_repaired(ui, &report.repaired, self.action);
        if report.skipped > 0 {
            let count = report.skipped;
            ui.label(format!("{count} élément(s) non traité(s)."));
        }
        if !report.done.is_empty() {
            ui.label("Les éléments réussis ont été retirés de la liste.");
            if self.action == Action::Encrypt {
                self.ui_generated(ui);
            }
        }
        ui.add_space(10.0);
    }

    pub(super) fn ui_done(&mut self, ui: &mut egui::Ui, report: &Report) {
        let messages = report.done.as_slice();
        let title = match (messages, self.action) {
            ([message], _) => message.clone(),
            (_, Action::Encrypt) => format!("{} éléments chiffrés", messages.len()),
            (_, Action::Decrypt) => format!("{} éléments déchiffrés", messages.len()),
            (_, Action::Check) => format!("{} éléments lisibles", messages.len()),
            (_, Action::Shred) => format!("{} éléments supprimés", messages.len()),
        };
        let (icon, color) = mark(ui, !report.damaged.is_empty());
        ui.label(
            egui::RichText::new(format!("{icon}  {title}"))
                .size(17.0)
                .color(color),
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
        ui_repaired(ui, &report.repaired, self.action);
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

/// Un fichier abîmé ne doit pas passer pour un fichier en bon état.
fn mark(ui: &egui::Ui, damaged: bool) -> (&'static str, egui::Color32) {
    if damaged {
        ("⚠", ui.visuals().warn_fg_color)
    } else {
        ("✔", SUCCESS)
    }
}

/// Signale d'éventuels restes, sans jamais les supprimer : ils peuvent appartenir à un
/// autre cryptfile encore ouvert.
pub(super) fn ui_interrupted(ui: &mut egui::Ui, paths: &[PathBuf]) {
    if paths.is_empty() {
        return;
    }
    section(
        ui,
        "⚠  Une opération a peut-être été interrompue ici",
        |ui| {
            ui.label(
                "Ces éléments temporaires peuvent contenir vos données en clair. Si aucun \
             autre cryptfile n'est en train de travailler, cliquez sur « Recommencer », \
             glissez-les ici, puis choisissez « Supprimer ».",
            );
            for path in paths.iter().take(SHOWN_FILES) {
                ui.label(path.display().to_string());
            }
            let others = paths.len().saturating_sub(SHOWN_FILES);
            if others > 0 {
                ui.label(format!("et {others} autres"));
            }
        },
    );
    ui.add_space(6.0);
}

/// Nombre de restes nommés à l'écran.
const SHOWN_FILES: usize = 5;

/// Nombre de fichiers abîmés nommés à l'écran.
const SHOWN_DAMAGED: usize = 100;

/// Prévient que des fichiers chiffrés étaient abîmés, même si tout est récupéré.
fn ui_repaired(ui: &mut egui::Ui, files: &[String], action: Action) {
    if files.is_empty() {
        return;
    }
    let (title, advice) = if action == Action::Check {
        (
            "⚠  Fichiers abîmés, mais encore réparables :",
            "Le disque ou la clé USB est peut-être en train de s'user. Déchiffrez ces \
             fichiers dès maintenant, puis chiffrez-les à nouveau sur un autre support.",
        )
    } else {
        (
            "⚠  Fichiers abîmés, mais récupérés sans perte :",
            "Le disque ou la clé USB est peut-être en train de s'user. Faites une copie \
             ailleurs, et chiffrez à nouveau ces fichiers.",
        )
    };
    ui.add_space(8.0);
    warning(ui, title);
    egui::ScrollArea::vertical()
        .id_salt("fichiers abimes")
        .max_height(110.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            for file in files.iter().take(SHOWN_DAMAGED) {
                ui.label(file);
            }
            let others = files.len().saturating_sub(SHOWN_DAMAGED);
            if others > 0 {
                ui.label(format!("et {others} autres"));
            }
        });
    ui.label(advice);
}
