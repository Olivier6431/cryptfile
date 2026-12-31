//! Accord demandé avant d'ouvrir un fichier anormalement coûteux.

use std::path::PathBuf;

use eframe::egui;

use cryptfile::crypto::cost::HeavyFile;

use crate::app::App;
use crate::options::{hint, warning};
use crate::selection::Selection;
use crate::widgets::name;

/// Fichiers refusés pour leur coût, et accord de l'utilisateur.
///
/// L'accord porte sur les fichiers affichés, au coût affiché, pour un seul lancement.
#[derive(Default)]
pub(super) struct Heavy {
    files: Vec<(PathBuf, HeavyFile)>,
    pub(super) accepted: bool,
}

impl Heavy {
    pub(super) fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Fichiers acceptés pour ce lancement. L'accord est consommé.
    pub(super) fn take_consent(&mut self) -> Vec<(PathBuf, HeavyFile)> {
        if std::mem::take(&mut self.accepted) {
            self.files.clone()
        } else {
            Vec::new()
        }
    }

    /// Ajoute les fichiers refusés par une opération. Un accord est à redemander.
    pub(super) fn add(&mut self, refused: Vec<(PathBuf, HeavyFile)>) {
        self.accepted = false;
        for (path, file) in refused {
            // Le fichier a pu changer depuis : seul le dernier refus compte.
            self.files.retain(|(p, _)| *p != path);
            self.files.push((path, file));
        }
    }

    /// Oublie les fichiers qui ne font plus partie des éléments choisis.
    pub(super) fn keep_only(&mut self, selection: &Selection) {
        self.accepted = false;
        self.files
            .retain(|(p, _)| selection.paths().any(|c| p.starts_with(c)));
    }
}

/// Ressources demandées, telles qu'elles sont affichées.
pub(super) fn shown_cost(file: &HeavyFile) -> String {
    format!(
        "{} Mio de mémoire, {} passe(s)",
        file.memory_mib(),
        file.kdf.iterations
    )
}

impl App {
    /// Propose d'ouvrir quand même les fichiers refusés pour leur coût.
    pub(super) fn ui_heavy(&mut self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        let (text, label) = if self.heavy.files.len() == 1 {
            (
                "⚠  Si ce fichier ne vient pas de vous, ne l'ouvrez pas :",
                "Je connais son origine : l'ouvrir quand même, cette fois",
            )
        } else {
            (
                "⚠  Si un seul de ces fichiers ne vient pas de vous, ne continuez pas :",
                "Je connais leur origine à tous : les ouvrir quand même, cette fois",
            )
        };
        warning(ui, text);
        egui::ScrollArea::vertical()
            .id_salt("fichiers couteux")
            .max_height(90.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (path, file) in &self.heavy.files {
                    ui.label(format!("{} : {}", name(path), shown_cost(file)))
                        .on_hover_text(path.display().to_string());
                }
            });
        ui.checkbox(&mut self.heavy.accepted, label);
        hint(
            ui,
            "L'ordinateur peut ralentir fortement pendant plusieurs minutes, sans \
             pouvoir annuler.",
        );
    }
}
