//! Section repliable, utilisable aussi par un outil d'accessibilité.

use eframe::egui;
use egui::accesskit::Action;
use egui::collapsing_header::{CollapsingHeader, CollapsingState};

/// Affiche une section repliée, que l'utilisateur ouvre s'il en a besoin.
///
/// egui 0.38 annonce une section dépliable, mais ignore les demandes « déplier » et
/// « replier » des lecteurs d'écran : elles sont traitées ici.
pub(super) fn section(ui: &mut egui::Ui, title: &str, content: impl FnOnce(&mut egui::Ui)) {
    let id = CollapsingHeader::new(title)
        .show(ui, content)
        .header_response
        .id;
    let asked = |action| ui.input(|input| input.has_accesskit_action_request(id, action));
    let (expand, collapse) = (asked(Action::Expand), asked(Action::Collapse));
    if ui.is_enabled() && (expand || collapse) {
        let mut state = CollapsingState::load_with_default_open(ui.ctx(), id, false);
        state.set_open(expand);
        state.store(ui.ctx());
        ui.ctx().request_repaint();
    }
}
