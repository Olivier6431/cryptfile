//! Ce que l'utilisateur doit toujours pouvoir voir : la fenêtre et l'élément actif.

use eframe::egui;
use egui::output::OutputEvent;
use egui::{Rect, Vec2, ViewportCommand, pos2, vec2};

/// Taille du contenu de la fenêtre, si l'écran est assez grand.
pub(super) const SIZE: Vec2 = vec2(460.0, 720.0);

/// Taille minimale : le bouton principal et un peu de formulaire.
pub(super) const MIN_SIZE: Vec2 = vec2(360.0, 260.0);

/// Hauteur de la barre des tâches de Windows 11. egui ne donne que la taille de l'écran.
const TASKBAR: f32 = 48.0;

/// À l'ouverture, remonte et réduit une fenêtre qui dépasse en bas de l'écran.
///
/// Ne fait plus rien ensuite : l'utilisateur place sa fenêtre où il veut.
pub(super) fn fit_once(ctx: &egui::Context) {
    let id = egui::Id::unique("fenetre adaptee");
    if ctx.data(|data| data.get_temp::<bool>(id)).is_some() {
        return;
    }
    let shown = ctx.input(|input| {
        let window = input.viewport();
        Some((window.monitor_size?, window.outer_rect?, window.inner_rect?))
    });
    // Position inconnue, par exemple sous Wayland : le système place la fenêtre.
    let Some((monitor, outer, inner)) = shown else {
        return;
    };
    ctx.data_mut(|data| data.insert_temp(id, true));
    if let Some((top, height)) = fitted(monitor.y, outer, inner.height()) {
        let size = vec2(inner.width(), height);
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
        ctx.send_viewport_cmd(ViewportCommand::OuterPosition(pos2(outer.min.x, top)));
    }
}

/// Nouveau haut de la fenêtre et nouvelle hauteur de son contenu, si elle dépasse.
fn fitted(monitor: f32, outer: Rect, content: f32) -> Option<(f32, f32)> {
    let limit = monitor - TASKBAR;
    // Hors de ces bornes, la fenêtre est sur un autre écran, dont la place est inconnue.
    let on_screen = (0.0..monitor).contains(&outer.min.y);
    if !on_screen || outer.max.y <= limit {
        return None;
    }
    let borders = (outer.height() - content).max(0.0);
    let height = content.min(limit - borders).max(MIN_SIZE.y);
    Some(((limit - borders - height).max(0.0), height))
}

/// Fait défiler la zone jusqu'à l'élément que la touche Tab vient d'atteindre.
///
/// egui 0.38 ne le fait pas. À appeler à la fin du contenu d'une zone qui défile.
pub(super) fn follow_focus(ui: &egui::Ui) {
    let moved = ui.output(|output| {
        let mut events = output.events.iter();
        events.any(|event| matches!(event, OutputEvent::FocusGained(_)))
    });
    let focused = ui.memory(egui::Memory::focused);
    if moved && let Some(element) = focused.and_then(|id| ui.ctx().read_response(id)) {
        // Un peu de marge montre aussi l'élément voisin.
        let margin = vec2(0.0, ui.spacing().interact_size.y);
        ui.scroll_to_rect(element.rect.expand2(margin), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bordures mesurées sous Windows 11 à 100 %.
    const BORDERS: f32 = 39.0;

    fn window(top: f32) -> Rect {
        Rect::from_min_size(pos2(78.0, top), SIZE + vec2(16.0, BORDERS))
    }

    #[test]
    fn a_window_fits_every_display() {
        for (pixels, scale) in [
            (768.0, 1.0),
            (768.0, 1.25),
            (768.0, 1.5),
            (1080.0, 1.0),
            (1080.0, 1.25),
            (1080.0, 1.5),
        ] {
            let monitor = pixels / scale;
            // Windows décale chaque nouvelle fenêtre, de 26 à 234 pixels.
            for top in [26.0, 130.0, 234.0] {
                let outer = window(top);
                let (top, height) = fitted(monitor, outer, SIZE.y).unwrap_or((top, SIZE.y));
                let bottom = top + height + BORDERS;
                assert!(
                    top >= 0.0 && bottom <= monitor - TASKBAR,
                    "{monitor} {bottom}"
                );
                assert!((MIN_SIZE.y..=SIZE.y).contains(&height));
            }
        }
    }

    #[test]
    fn a_window_that_fits_or_is_elsewhere_is_left_alone() {
        assert_eq!(fitted(1080.0, window(234.0), SIZE.y), None);
        // Écrans placés au-dessus et au-dessous du premier.
        assert_eq!(fitted(1080.0, window(-900.0), SIZE.y), None);
        assert_eq!(fitted(1080.0, window(1200.0), SIZE.y), None);
    }

    #[test]
    fn a_tiny_display_keeps_a_usable_window() {
        assert_eq!(fitted(200.0, window(26.0), SIZE.y), Some((0.0, MIN_SIZE.y)));
    }
}
