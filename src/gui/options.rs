//! Réglages choisis par l'utilisateur, et leur affichage.

use std::path::PathBuf;

use eframe::egui;

use cryptfile::pipeline::CAN_DELETE_VERIFIED;

use crate::app::{Action, App};
use crate::section::section;

// Chaque booléen est une case à cocher, indépendante des autres.
#[allow(clippy::struct_excessive_bools)]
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

impl Options {
    /// Réglage qui, avec le déni plausible, donne au résultat une taille reconnaissable.
    ///
    /// Le format 2 ne permet pas de l'éviter : voir `deni-plausible.md`.
    pub(super) fn size_clue(&self, has_dir: bool) -> Option<&'static str> {
        if !self.deniable {
            return None;
        }
        if self.reed_solomon {
            return Some(
                "⚠  Avec « Résister aux petits dégâts », la taille du résultat peut trahir \
                 cryptfile. Décochez cette option si la discrétion compte plus.",
            );
        }
        (has_dir && !self.compress).then_some(
            "⚠  La taille d'un dossier chiffré peut trahir cryptfile. Pour l'éviter, \
             cochez « Réduire la taille ».",
        )
    }
}

/// Couleurs du thème : lisibles en clair comme en sombre.
pub(super) fn warning(ui: &mut egui::Ui, text: &str) {
    ui.colored_label(ui.visuals().warn_fg_color, text);
}

pub(super) fn hint(ui: &mut egui::Ui, text: &str) {
    ui.weak(text);
}

impl App {
    pub(super) fn ui_options(&mut self, ui: &mut egui::Ui) {
        match self.action {
            Action::Encrypt => {
                section(ui, "Options avancées", |ui| {
                    self.ui_advanced(ui);
                    ui.add_space(6.0);
                    ui.strong("Fichier-clé");
                    self.ui_keyfiles(ui);
                });
                ui.add_space(4.0);
                self.ui_shred_after(ui, "Supprimer les originaux une fois le résultat vérifié");
            }
            Action::Decrypt => {
                self.ui_needed_keyfiles(ui);
                ui.add_space(4.0);
                self.ui_shred_after(ui, "Supprimer les fichiers chiffrés une fois vérifiés");
                if !self.heavy.is_empty() {
                    self.ui_heavy(ui);
                }
            }
            Action::Check => {
                self.ui_needed_keyfiles(ui);
                if !self.heavy.is_empty() {
                    self.ui_heavy(ui);
                }
            }
            Action::Shred => {
                warning(
                    ui,
                    "⚠  Le contenu sera perdu, sans passer par la corbeille.",
                );
                hint(
                    ui,
                    "Sur un SSD, d'anciennes copies peuvent rester récupérables.",
                );
            }
        }
    }

    /// Fichiers-clés d'un fichier déjà chiffré.
    fn ui_needed_keyfiles(&mut self, ui: &mut egui::Ui) {
        if self.selection.needs_keyfile() {
            ui.strong(if self.selection.len() == 1 {
                "🔑  Ce fichier demande un fichier-clé"
            } else {
                "🔑  Au moins un fichier demande un fichier-clé"
            });
            self.ui_keyfiles(ui);
        } else if self.selection.has_unknown() {
            // Dossier ou déni plausible : impossible de le savoir.
            section(ui, "J'ai utilisé un fichier-clé", |ui| {
                self.ui_keyfiles(ui)
            });
        }
    }

    /// Absent là où un fichier modifié au dernier moment pourrait être perdu.
    fn ui_shred_after(&mut self, ui: &mut egui::Ui, label: &str) {
        if CAN_DELETE_VERIFIED {
            ui.checkbox(&mut self.options.shred_after, label);
        }
    }

    fn ui_advanced(&mut self, ui: &mut egui::Ui) {
        let has_dir = self.selection.has_dir();
        let options = &mut self.options;
        let before = options.size_clue(has_dir);

        if has_dir {
            let label = "Dossier : un résultat par fichier, au lieu d'un seul";
            ui.add_enabled(
                !options.deniable,
                egui::Checkbox::new(&mut options.per_file, label),
            )
            .on_hover_text("Les noms des fichiers et des sous-dossiers restent visibles.");
        }
        ui.checkbox(&mut options.compress, "Réduire la taille")
            .on_hover_text("Compression gzip. Peu utile pour les photos et les vidéos.");
        ui.checkbox(&mut options.reed_solomon, "Résister aux petits dégâts")
            .on_hover_text(
                "Reed-Solomon : répare quelques octets abîmés. Environ 6 % plus gros, \
                 et plus lent.",
            );
        ui.checkbox(&mut options.paranoid, "Protection maximale")
            .on_hover_text(
                "Mode paranoïaque : AES-256-GCM puis XChaCha20-Poly1305. Plus lent, \
                 et utilise 1 Gio de mémoire.",
            );
        ui.add_enabled(
            !options.deniable,
            egui::Checkbox::new(&mut options.pad, "Cacher la taille exacte"),
        )
        .on_hover_text("Ajoute des octets pour arrondir la taille.");
        let deniable = ui
            .checkbox(&mut options.deniable, "Rendre méconnaissable")
            .on_hover_text(
                "Déni plausible : rien dans le contenu du résultat n'indique cryptfile. Sa \
                 présence peut quand même intriguer. Plus lent, et utilise 1 Gio de \
                 mémoire.",
            );
        if deniable.changed() && options.deniable {
            // Incompatibles : la fin du fichier ou les noms le trahiraient.
            options.pad = false;
            options.per_file = false;
        }
        if let Some(clue) = options.size_clue(has_dir) {
            let shown = ui.colored_label(ui.visuals().warn_fg_color, clue);
            if before != Some(clue) {
                // Il vient d'apparaître, peut-être sous le bord de la page.
                shown.scroll_to_me(None);
            }
        }
        if options.deniable {
            hint(
                ui,
                "Donnez ensuite un nom neutre au résultat. Pour le rouvrir, choisissez \
                 vous-même « Déchiffrer ».",
            );
        }
    }
}
