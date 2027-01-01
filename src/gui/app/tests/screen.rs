//! Fenêtre simulée, lue comme le ferait un outil d'accessibilité.

use egui::accesskit::{Node, NodeId};

use super::*;

/// Fenêtre suivie par un outil d'accessibilité, comme un lecteur d'écran.
pub(super) struct Screen {
    ctx: egui::Context,
    pub(super) size: egui::Vec2,
    nodes: Vec<(NodeId, Node)>,
    focus: NodeId,
    seconds: f64,
}

impl Screen {
    pub(super) fn new(app: &mut App) -> Self {
        Self::sized(app, egui::vec2(460.0, 720.0))
    }

    /// Fenêtre dont le contenu a cette taille, en points.
    pub(super) fn sized(app: &mut App, size: egui::Vec2) -> Self {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut screen = Self {
            ctx,
            size,
            nodes: Vec::new(),
            focus: NodeId(0),
            seconds: 0.0,
        };
        // La place du bouton est connue après la première image.
        screen.show(app, Vec::new());
        screen.show(app, Vec::new());
        screen
    }

    pub(super) fn show(&mut self, app: &mut App, events: Vec<egui::Event>) {
        // Une seconde par image : les animations sont finies.
        self.seconds += 1.0;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, self.size)),
            time: Some(self.seconds),
            events,
            ..Default::default()
        };
        let mut output = self.ctx.run_ui(input, |ui| app.show(ui));
        let update = output.platform_output.accesskit_update.take().unwrap();
        self.nodes = update.nodes;
        self.focus = update.focus;
        output.drop_without_applying_deltas();
    }

    /// Appuie sur une touche, puis laisse le défilement se finir.
    pub(super) fn press(&mut self, app: &mut App, key: egui::Key) {
        let event = |pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        self.show(app, vec![event(true), event(false)]);
        self.show(app, Vec::new());
        self.show(app, Vec::new());
    }

    pub(super) fn find(&self, text: &str) -> Option<&(NodeId, Node)> {
        let is = |shown: Option<&str>| shown.is_some_and(|s| s.contains(text));
        let mut nodes = self.nodes.iter();
        nodes.find(|(_, node)| is(node.label()) || is(node.value()))
    }

    /// Nom et place de l'élément qui reçoit le clavier.
    pub(super) fn focused(&self) -> Option<(String, bool)> {
        let (_, node) = self.nodes.iter().find(|(id, _)| *id == self.focus)?;
        let name = node.label().or(node.value()).unwrap_or_default();
        Some((name.trim().to_owned(), self.is_visible(node)))
    }

    /// L'élément est-il entièrement dans la fenêtre ?
    pub(super) fn is_visible(&self, node: &Node) -> bool {
        node.bounds().is_some_and(|b| {
            b.y0 >= 0.0
                && b.x0 >= 0.0
                && b.y1 <= f64::from(self.size.y)
                && b.x1 <= f64::from(self.size.x)
        })
    }
}
