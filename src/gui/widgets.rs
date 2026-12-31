//! Les trois écrans : choix du fichier, formulaire, résultat.

use std::path::{Path, PathBuf};

use eframe::egui;

use crate::app::{Action, App};
use crate::options::hint;
use crate::worker::planned_output;

const SUCCESS: egui::Color32 = egui::Color32::from_rgb(40, 150, 70);
const ERROR: egui::Color32 = egui::Color32::from_rgb(215, 60, 60);

impl App {
    // ── 1. Choisir ───────────────────────────────────────────────────────────

    pub(super) fn ui_start(&mut self, ui: &mut egui::Ui) {
        drop_zone(ui, "📂   Glissez un fichier ou un dossier ici", 130.0);
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label("ou");
            if ui.button("Choisir un fichier…").clicked()
                && let Some(path) = rfd::FileDialog::new().pick_file()
            {
                self.select(path);
            }
            if ui.button("Choisir un dossier…").clicked()
                && let Some(path) = rfd::FileDialog::new().pick_folder()
            {
                self.select(path);
            }
        });
        ui.add_space(12.0);
        hint(
            ui,
            "Protégez un fichier par mot de passe, ou rouvrez un fichier déjà \
             chiffré : il sera reconnu automatiquement.",
        );
    }

    // ── 2. Remplir ───────────────────────────────────────────────────────────

    pub(super) fn ui_form(&mut self, ui: &mut egui::Ui, path: &Path) {
        let icon = if path.is_dir() { "📁" } else { "📄" };
        drop_zone(ui, &format!("{icon}   {}", name(path)), 64.0);
        ui.add_space(6.0);

        // Rien n'est modifiable pendant une opération.
        ui.add_enabled_ui(self.worker.is_none(), |ui| self.ui_choices(ui));
        ui.add_space(12.0);

        if let Some(worker) = &self.worker {
            let position = worker.pb.position() as f32;
            let total = worker.pb.length().unwrap_or(1).max(1) as f32;
            ui.label("En cours, ne fermez pas la fenêtre…");
            ui.add(
                egui::ProgressBar::new(position / total)
                    .animate(true)
                    .show_percentage(),
            );
        } else {
            self.ui_launch(ui, path);
        }

        if let Some(Err(message)) = &self.status {
            ui.add_space(10.0);
            ui.colored_label(ERROR, format!("⚠  {message}"));
        }
    }

    fn ui_choices(&mut self, ui: &mut egui::Ui) {
        if ui.button("↩  Choisir un autre fichier").clicked() {
            self.reset();
            return;
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label("Que voulez-vous faire ?");
            ui.radio_value(&mut self.action, Action::Encrypt, "Chiffrer");
            ui.radio_value(&mut self.action, Action::Decrypt, "Déchiffrer");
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
    fn ui_launch(&mut self, ui: &mut egui::Ui, path: &Path) {
        if self.action != Action::Shred {
            let result = match planned_output(path, self.action, &self.options) {
                Some(output) => format!("Résultat : « {} », au même endroit.", name(&output)),
                None => format!("Résultat : dans le dossier « {} ».", name(path)),
            };
            ui.label(result);
            ui.add_space(6.0);
        }

        let missing = self.missing();
        let label = match self.action {
            Action::Encrypt => "  Chiffrer  ",
            Action::Decrypt => "  Déchiffrer  ",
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

    /// Ce qu'il reste à remplir avant de pouvoir lancer l'opération.
    pub(super) fn missing(&self) -> Option<&'static str> {
        let confirmed = self.password == self.password_confirm;
        match self.action {
            Action::Shred => None,
            _ if self.password.is_empty() => Some("Saisissez un mot de passe."),
            Action::Encrypt if self.password_confirm.is_empty() => {
                Some("Saisissez le mot de passe une seconde fois.")
            }
            Action::Encrypt if !confirmed => Some("Les deux mots de passe sont différents."),
            Action::Decrypt if self.needs_keyfile() && self.options.keyfiles.is_empty() => {
                Some("Choisissez le fichier-clé utilisé au chiffrement.")
            }
            _ => None,
        }
    }

    // ── 3. Résultat ──────────────────────────────────────────────────────────

    pub(super) fn ui_done(&mut self, ui: &mut egui::Ui, message: &str) {
        ui.label(
            egui::RichText::new(format!("✔  {message}"))
                .size(17.0)
                .color(SUCCESS),
        );
        if let Some(folder) = self.file.as_deref().and_then(Path::parent) {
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
        if ui.button("Traiter un autre fichier").clicked() {
            self.reset();
        }
    }
}

/// Zone de dépôt. Toute la fenêtre accepte en fait les fichiers.
fn drop_zone(ui: &mut egui::Ui, text: &str, height: f32) {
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

pub(super) fn name(path: &Path) -> String {
    let name = PathBuf::from(path.file_name().unwrap_or(path.as_os_str()));
    name.to_string_lossy().into_owned()
}
