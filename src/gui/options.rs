//! Réglages choisis par l'utilisateur, et leur affichage.

use std::path::PathBuf;

use eframe::egui;

use crate::app::{Action, App};

#[derive(Default, Clone)]
pub(super) struct Options {
    pub(super) compress: bool,
    pub(super) reed_solomon: bool,
    pub(super) paranoid: bool,
    pub(super) pad: bool,
    pub(super) deniable: bool,
    /// Dossier : un fichier chiffré par fichier, au lieu d'un seul au total.
    pub(super) per_file: bool,
    pub(super) shred_after: bool,
    pub(super) keyfiles: Vec<PathBuf>,
    pub(super) keyfile_ordered: bool,
}

/// Couleurs du thème : lisibles en clair comme en sombre.
fn warning(ui: &mut egui::Ui, text: &str) {
    ui.colored_label(ui.visuals().warn_fg_color, text);
}

fn hint(ui: &mut egui::Ui, text: &str) {
    ui.weak(text);
}

impl App {
    pub(super) fn ui_options(&mut self, ui: &mut egui::Ui) {
        match self.action {
            Action::Encrypt => self.ui_encrypt_options(ui),
            Action::Decrypt => {
                ui.checkbox(
                    &mut self.options.shred_after,
                    "Supprimer le fichier chiffré après déchiffrement",
                );
            }
            Action::Shred => {
                hint(
                    ui,
                    "ℹ  Écrasement aléatoire + suppression. Efficacité limitée sur SSD.",
                );
            }
        }
    }

    fn ui_encrypt_options(&mut self, ui: &mut egui::Ui) {
        let is_dir = self.file.as_ref().is_some_and(|p| p.is_dir());
        let options = &mut self.options;

        if is_dir {
            let label = "Chiffrer chaque fichier séparément  (noms visibles)";
            ui.add_enabled(
                !options.deniable,
                egui::Checkbox::new(&mut options.per_file, label),
            );
        }
        ui.checkbox(&mut options.compress, "Compression gzip");
        ui.checkbox(
            &mut options.reed_solomon,
            "Reed-Solomon  (correction d'erreurs)",
        );
        ui.checkbox(
            &mut options.paranoid,
            "Mode paranoïaque  (AES-256-GCM + XChaCha20)",
        );
        ui.add_enabled(
            !options.deniable,
            egui::Checkbox::new(&mut options.pad, "Masquer la taille réelle"),
        );
        let deniable = ui.checkbox(
            &mut options.deniable,
            "Déni plausible  (ressemble à des octets aléatoires)",
        );
        if deniable.changed() && options.deniable {
            // Incompatibles : la fin du fichier ou les noms le trahiraient.
            options.pad = false;
            options.per_file = false;
        }
        if options.deniable {
            hint(ui, "ℹ  Donnez ensuite un nom neutre au fichier créé.");
        }

        ui.checkbox(
            &mut options.shred_after,
            "Supprimer l'original après chiffrement",
        );
        if options.shred_after {
            ui.add_space(2.0);
            warning(
                ui,
                "⚠  Sans le mot de passe, le contenu sera irrécupérable.",
            );
        }
    }

    pub(super) fn ui_keyfiles(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Keyfiles (facultatif) :");
            let label = if self.adding_keyfiles {
                "Annuler"
            } else {
                "➕  Ajouter"
            };
            if ui.button(label).clicked() {
                self.adding_keyfiles = !self.adding_keyfiles;
            }
        });
        if self.adding_keyfiles {
            hint(ui, "Glissez le keyfile dans la fenêtre.");
        }

        let mut removed = None;
        for (i, keyfile) in self.options.keyfiles.iter().enumerate() {
            ui.horizontal(|ui| {
                let name = keyfile.file_name().unwrap_or_default().to_string_lossy();
                ui.label(format!("{}.  {name}", i + 1))
                    .on_hover_text(keyfile.display().to_string());
                if ui.small_button("Retirer").clicked() {
                    removed = Some(i);
                }
            });
        }
        if let Some(i) = removed {
            self.options.keyfiles.remove(i);
        }

        let several = self.options.keyfiles.len() > 1;
        match self.action {
            Action::Encrypt if !self.options.keyfiles.is_empty() => {
                if several {
                    ui.checkbox(
                        &mut self.options.keyfile_ordered,
                        "L'ordre des keyfiles compte",
                    );
                }
                warning(ui, "⚠  Un keyfile perdu rend le fichier irrécupérable.");
            }
            Action::Decrypt if several => {
                hint(ui, "Gardez l'ordre utilisé au chiffrement, s'il comptait.");
            }
            _ => {}
        }
    }

    /// Ajoute les fichiers déposés aux keyfiles, sans doublon ni dossier.
    pub(super) fn add_keyfiles(&mut self, paths: Vec<PathBuf>) {
        for path in paths {
            if !path.is_dir() && !self.options.keyfiles.contains(&path) {
                self.options.keyfiles.push(path);
            }
        }
        self.adding_keyfiles = false;
    }
}
