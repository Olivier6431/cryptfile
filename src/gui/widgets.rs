//! Choix des fichiers et formulaire.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use eframe::egui;
use indicatif::ProgressBar;

use crate::app::{Action, App, Report};
use crate::options::{hint, warning};
use crate::report::ui_interrupted;
use crate::worker::planned_output;

impl App {
    // ── 1. Choisir ───────────────────────────────────────────────────────────

    pub(super) fn ui_start(&mut self, ui: &mut egui::Ui) {
        drop_zone(ui, "📂   Glissez des fichiers ou des dossiers ici", 130.0);
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label("ou");
            self.ui_pick(ui, "Choisir");
        });
        ui.add_space(12.0);
        hint(
            ui,
            "Protégez vos fichiers par mot de passe, ou rouvrez des fichiers déjà \
             chiffrés : ils seront reconnus automatiquement.",
        );
    }

    // ── 2. Remplir ───────────────────────────────────────────────────────────

    pub(super) fn ui_form(&mut self, ui: &mut egui::Ui, report: &Report) {
        self.ui_report(ui, report);
        self.ui_selection(ui);
        ui.add_space(6.0);
        if self.worker.is_none() {
            ui_interrupted(ui, &self.interrupted);
        }

        // Rien n'est modifiable pendant une opération.
        ui.add_enabled_ui(self.worker.is_none(), |ui| self.ui_choices(ui));
    }

    /// Bouton principal ou avancement, toujours visibles sous le formulaire.
    pub(super) fn ui_footer(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        if let Some(worker) = &self.worker {
            ui.label(if self.closing {
                "Arrêt en cours : la fenêtre se fermera ensuite."
            } else {
                "En cours…"
            });
            let current = worker.current.load(Ordering::Relaxed);
            if self.selection.len() > 1
                && let Some(path) = self.selection.paths().nth(current)
            {
                let count = self.selection.len();
                ui.label(format!(
                    "{} sur {count} : {}",
                    current.saturating_add(1),
                    name(path)
                ));
            }
            ui.add(
                egui::ProgressBar::new(progress(&worker.pb))
                    .animate(true)
                    .show_percentage(),
            );
            ui.add_space(6.0);
            if !worker.cancel.is_requested() {
                if ui.button("  Annuler  ").clicked() {
                    worker.cancel.request();
                }
            } else if self.action == Action::Shred {
                ui.label("Annulation… Le fichier commencé sera quand même supprimé.");
            } else if self.action == Action::Decrypt {
                // Écraser prend à peu près autant de temps que ce qui a été écrit.
                ui.label("Annulation… Les données déjà déchiffrées sont effacées.");
            } else {
                ui.label("Annulation…");
            }
        } else {
            self.ui_launch(ui);
        }
    }

    /// Boutons d'ajout. `verb` est « Choisir » ou « Ajouter ».
    fn ui_pick(&mut self, ui: &mut egui::Ui, verb: &str) {
        let mut picked = None;
        if ui.button(format!("{verb} des fichiers…")).clicked() {
            picked = rfd::FileDialog::new().pick_files();
        }
        if ui.button(format!("{verb} des dossiers…")).clicked() {
            picked = rfd::FileDialog::new().pick_folders();
        }
        if let Some(paths) = picked {
            self.select(paths);
        }
    }

    fn ui_choices(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            self.ui_pick(ui, "Ajouter");
            if ui.button("↩  Recommencer").clicked() {
                self.reset();
            }
        });
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Que voulez-vous faire ?");
            ui.radio_value(&mut self.action, Action::Encrypt, "Chiffrer");
            ui.radio_value(&mut self.action, Action::Decrypt, "Déchiffrer");
            ui.radio_value(&mut self.action, Action::Check, "Vérifier")
                .on_hover_text("Contrôle qu'un fichier chiffré n'est pas abîmé.");
            ui.radio_value(&mut self.action, Action::Shred, "Supprimer");
        });
        ui.add_space(10.0);
        if self.action != Action::Shred {
            self.ui_password(ui);
            ui.add_space(8.0);
        }
        self.ui_options(ui);
    }

    /// Annonce le résultat, puis affiche le bouton ou ce qu'il manque.
    fn ui_launch(&mut self, ui: &mut egui::Ui) {
        let opening = matches!(self.action, Action::Decrypt | Action::Check);
        if opening && self.selection.is_mixed() {
            warning(ui, "⚠  Certains éléments ne semblent pas chiffrés.");
        }
        if self.action != Action::Shred {
            ui.label(self.announced_result());
            ui.add_space(6.0);
        }

        let missing = self.missing();
        let label = match self.action {
            Action::Encrypt => "  Chiffrer  ",
            Action::Decrypt => "  Déchiffrer  ",
            Action::Check => "  Vérifier  ",
            Action::Shred => "  Supprimer définitivement…  ",
        };
        let button = egui::Button::new(egui::RichText::new(label).size(17.0));
        if ui.add_enabled(missing.is_none(), button).clicked() {
            self.request_launch();
        }
        if let Some(missing) = missing {
            ui.label(missing);
        }
    }

    fn announced_result(&self) -> String {
        if self.action == Action::Check {
            return "Tout est relu en mémoire : rien n'est écrit ni modifié.".into();
        }
        let Some(source) = self.selection.single() else {
            return "Résultat : un par élément, à côté de l'original.".into();
        };
        match planned_output(&source.path, self.action, &self.options) {
            Some(output) => format!("Résultat : « {} », au même endroit.", name(&output)),
            None => format!("Résultat : dans le dossier « {} ».", name(&source.path)),
        }
    }

    /// Ce qu'il reste à remplir avant de pouvoir lancer l'opération.
    pub(super) fn missing(&self) -> Option<&'static str> {
        let confirmed = self.password == self.password_confirm;
        match self.action {
            _ if self.selection.is_nested() => {
                Some("Un élément est déjà dans un des dossiers choisis : retirez l'un des deux.")
            }
            Action::Shred => None,
            Action::Encrypt if self.selection.is_mixed() => {
                Some("Certains fichiers sont déjà chiffrés : retirez-les de la liste.")
            }
            _ if self.password.is_empty() => Some("Saisissez un mot de passe."),
            Action::Encrypt if self.password_confirm.is_empty() => {
                Some("Saisissez le mot de passe une seconde fois.")
            }
            Action::Encrypt if !confirmed => Some("Les deux mots de passe sont différents."),
            Action::Decrypt | Action::Check
                if self.selection.needs_keyfile() && self.options.keyfiles.is_empty() =>
            {
                Some("Choisissez le fichier-clé utilisé au chiffrement.")
            }
            _ => None,
        }
    }
}

/// Zone de dépôt. Toute la fenêtre accepte en fait les fichiers.
pub(super) fn drop_zone(ui: &mut egui::Ui, text: &str, height: f32) {
    let hovering = ui.input(|i| !i.raw.hovered_files.is_empty());
    let text = if hovering {
        "Relâchez pour choisir"
    } else {
        text
    };
    let visuals = ui.visuals();
    let (fill, border, color) = if hovering {
        let selection = visuals.selection;
        (selection.bg_fill, selection.stroke, selection.stroke.color)
    } else {
        let border = visuals.widgets.inactive.fg_stroke;
        (visuals.faint_bg_color, border, visuals.text_color())
    };
    let size = egui::vec2(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter()
        .rect(rect, 10.0, fill, border, egui::StrokeKind::Inside);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(16.0),
        color,
    );
}

/// Avancement entre 0 et 1, arrondi au millième.
fn progress(pb: &ProgressBar) -> f32 {
    let total = pb.length().unwrap_or(1).max(1);
    let thousandths = u128::from(pb.position())
        .saturating_mul(1000)
        .checked_div(total.into())
        .unwrap_or(0);
    f32::from(u16::try_from(thousandths).unwrap_or(1000).min(1000)) / 1000.0
}

pub(super) fn name(path: &Path) -> String {
    let name = PathBuf::from(path.file_name().unwrap_or(path.as_os_str()));
    name.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_stays_between_zero_and_one() {
        for (position, total, expected) in [
            (0, 0, 0.0),
            (1, 2, 0.5),
            (u64::MAX / 2, u64::MAX, 0.499),
            (u64::MAX, u64::MAX, 1.0),
            (5, 2, 1.0),
        ] {
            let pb = ProgressBar::hidden();
            pb.set_length(total);
            pb.set_position(position);
            let shown = progress(&pb);
            assert!(
                (shown - expected).abs() < 1e-6,
                "{position}/{total} : {shown}"
            );
        }
    }
}
