//! Confirmation avant toute suppression.

use eframe::egui;

use crate::app::{Action, App};

/// Nombre d'éléments nommés dans la fenêtre.
const SHOWN: usize = 5;

/// Jamais affiché : une vérification ne demande pas de confirmation.
const NOTHING_DELETED: &str = "Rien ne sera supprimé.";

impl App {
    /// Lance l'opération, ou demande d'abord confirmation si elle supprime.
    pub(super) fn request_launch(&mut self) {
        let deletes = match self.action {
            Action::Shred => true,
            Action::Encrypt | Action::Decrypt => self.options.shred_after,
            // La case a pu être cochée pour une autre action.
            Action::Check => false,
        };
        if deletes {
            self.confirming = true;
        } else {
            self.launch_worker();
        }
    }

    pub(super) fn ui_confirmation(&mut self, ctx: &egui::Context) {
        if !self.confirming {
            return;
        }
        if self.selection.is_empty() {
            self.confirming = false;
            return;
        }
        let consequence = match self.selection.single() {
            Some(source) => self.single_consequence(source.is_dir),
            None => self.several_consequence(),
        };

        let mut accepted = false;
        let response = egui::Modal::new(egui::Id::unique("confirmation")).show(ctx, |ui| {
            ui.set_max_width(360.0);
            ui.heading("⚠  Confirmer la suppression");
            ui.add_space(8.0);
            for path in self.selection.paths().take(SHOWN) {
                ui.label(egui::RichText::new(path.display().to_string()).strong());
            }
            let others = self.selection.len().saturating_sub(SHOWN);
            if others > 0 {
                ui.strong(format!("et {others} autres"));
            }
            ui.add_space(6.0);
            ui.label(consequence);
            ui.label("Cette suppression est irréversible.");
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.button("  Annuler  ").clicked() {
                    ui.close();
                }
                let delete = egui::RichText::new("  Supprimer  ")
                    .color(egui::Color32::WHITE)
                    .strong();
                let button = egui::Button::new(delete).fill(egui::Color32::from_rgb(180, 40, 40));
                if ui.add(button).clicked() {
                    accepted = true;
                }
            });
        });

        // Annuler, Échap ou un clic à côté ferment sans rien supprimer.
        if accepted {
            self.confirming = false;
            self.launch_worker();
        } else if response.should_close() {
            self.confirming = false;
        }
    }

    fn single_consequence(&self, is_dir: bool) -> &'static str {
        match (self.action, is_dir) {
            (Action::Encrypt, false) => {
                "L'original sera supprimé une fois le fichier chiffré vérifié."
            }
            (Action::Encrypt, true) if !self.options.per_file => {
                "Le dossier et tout son contenu seront supprimés une fois le fichier \
                 chiffré vérifié."
            }
            (Action::Encrypt, true) => {
                "Chaque original sera supprimé une fois son fichier chiffré vérifié."
            }
            (Action::Decrypt, false) => "Le fichier chiffré sera supprimé après déchiffrement.",
            (Action::Decrypt, true) => {
                "Les fichiers .crypt de ce dossier seront supprimés après déchiffrement."
            }
            (Action::Check, _) => NOTHING_DELETED,
            (Action::Shred, false) => "Ce fichier sera supprimé définitivement.",
            (Action::Shred, true) => {
                "Ce dossier et TOUT son contenu, sous-dossiers compris, seront \
                 supprimés définitivement."
            }
        }
    }

    fn several_consequence(&self) -> &'static str {
        match (self.action, self.selection.has_dir()) {
            (Action::Encrypt, false) => {
                "Chaque original sera supprimé une fois son fichier chiffré vérifié."
            }
            (Action::Encrypt, true) => {
                "Chaque original, dossiers et contenu compris, sera supprimé une fois \
                 son fichier chiffré vérifié."
            }
            (Action::Decrypt, false) => {
                "Chaque fichier chiffré sera supprimé après son déchiffrement."
            }
            (Action::Decrypt, true) => {
                "Chaque fichier chiffré, y compris dans les dossiers, sera supprimé \
                 après son déchiffrement."
            }
            (Action::Check, _) => NOTHING_DELETED,
            (Action::Shred, false) => "TOUS ces fichiers seront supprimés définitivement.",
            (Action::Shred, true) => {
                "TOUS ces éléments, dossiers et contenu compris, seront supprimés \
                 définitivement."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Options;

    #[test]
    fn checking_never_asks_nor_deletes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = tmp.path().join("a.crypt");
        std::fs::write(&file, b"important").unwrap();
        let mut app = App {
            action: Action::Check,
            options: Options {
                shred_after: true, // Coché avant de changer d'action.
                ..Default::default()
            },
            ..Default::default()
        };
        app.selection.add(vec![file.clone()]);
        app.request_launch();
        assert!(!app.confirming);
        assert!(app.worker.take().unwrap().first_result().is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"important");
    }

    #[test]
    fn deleting_always_asks_first() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = tmp.path().join("important.txt");
        std::fs::write(&file, b"important").unwrap();

        for (action, shred_after) in [
            (Action::Shred, false),
            (Action::Encrypt, true),
            (Action::Decrypt, true),
        ] {
            let mut app = App {
                action,
                options: Options {
                    shred_after,
                    ..Default::default()
                },
                ..Default::default()
            };
            app.selection.add(vec![file.clone()]);
            app.request_launch();
            assert!(app.confirming && app.worker.is_none());

            // Afficher la fenêtre ne suffit pas à lancer l'opération.
            egui::Context::default()
                .run_ui(egui::RawInput::default(), |ui| {
                    app.ui_confirmation(ui.ctx())
                })
                .drop_without_applying_deltas();
            assert!(app.confirming && app.worker.is_none());
            assert_eq!(std::fs::read(&file).unwrap(), b"important");
        }
    }

    /// Affiche une image et retourne la position du texte `label`.
    fn frame(
        ctx: &egui::Context,
        app: &mut App,
        events: Vec<egui::Event>,
        label: &str,
    ) -> Option<egui::Pos2> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(520.0, 640.0),
            )),
            events,
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| app.ui_confirmation(ui.ctx()));
        let position = output.shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().trim() == label => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        });
        output.drop_without_applying_deltas();
        position
    }

    /// Ouvre la confirmation de suppression de `file` et clique sur `label`.
    fn click(file: &std::path::Path, label: &str) -> App {
        let ctx = egui::Context::default();
        let mut app = App {
            action: Action::Shred,
            ..Default::default()
        };
        app.selection.add(vec![file.to_path_buf()]);
        app.request_launch();
        // Les premières images servent à egui pour placer la fenêtre.
        for _ in 0..3 {
            frame(&ctx, &mut app, vec![], label);
        }
        let pos = frame(&ctx, &mut app, vec![], label).expect("bouton introuvable");
        frame(&ctx, &mut app, vec![egui::Event::PointerMoved(pos)], label);
        for pressed in [true, false] {
            let event = egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(&ctx, &mut app, vec![event], label);
        }
        app
    }

    #[test]
    fn cancel_keeps_the_file_and_delete_removes_it() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = tmp.path().join("jetable.txt");
        std::fs::write(&file, b"jetable").unwrap();

        let app = click(&file, "Annuler");
        assert!(!app.confirming && app.worker.is_none());
        assert!(file.exists());

        let app = click(&file, "Supprimer");
        assert!(!app.confirming);
        let worker = app.worker.as_ref().expect("opération non lancée");
        assert!(worker.first_result().is_ok());
        assert!(!file.exists());
    }
}
