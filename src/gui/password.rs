//! Saisie du mot de passe.

use eframe::egui;

use crate::app::{Action, App};

impl App {
    pub(super) fn ui_password(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("mot de passe").show(ui, |ui| {
            ui.label("Mot de passe");
            ui.horizontal(|ui| {
                ui.add(field(&mut self.password, self.show_password));
                let label = if self.show_password {
                    "Masquer"
                } else {
                    "Afficher"
                };
                if ui.button(label).clicked() {
                    self.show_password = !self.show_password;
                }
            });
            ui.end_row();

            if self.action == Action::Encrypt {
                ui.label("Encore une fois");
                ui.add(field(&mut self.password_confirm, self.show_password));
                ui.end_row();
            }
        });
        if self.action == Action::Encrypt {
            ui.add_space(4.0);
            self.ui_generator(ui);
        }
    }
}

fn field(text: &mut String, visible: bool) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(text)
        .password(!visible)
        .desired_width(220.0)
}
