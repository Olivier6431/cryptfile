//! « Options avancées » : ouverture par un outil d'accessibilité et avertissements.

use egui::accesskit::{Action as Request, ActionRequest, Node, NodeId, TreeId};

use super::*;

const SECTION: &str = "Options avancées";
const INSIDE: &str = "Rendre méconnaissable";

/// Fenêtre suivie par un outil d'accessibilité, comme un lecteur d'écran.
struct Screen {
    ctx: egui::Context,
    nodes: Vec<(NodeId, Node)>,
    seconds: f64,
}

impl Screen {
    fn new(app: &mut App) -> Self {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut screen = Self {
            ctx,
            nodes: Vec::new(),
            seconds: 0.0,
        };
        screen.show(app, Vec::new());
        screen
    }

    fn show(&mut self, app: &mut App, events: Vec<egui::Event>) {
        // Une seconde par image : les animations sont finies.
        self.seconds += 1.0;
        let input = egui::RawInput {
            time: Some(self.seconds),
            events,
            ..Default::default()
        };
        let mut output = self.ctx.run_ui(input, |ui| app.show(ui));
        let update = output.platform_output.accesskit_update.take();
        self.nodes = update.unwrap().nodes;
        output.drop_without_applying_deltas();
    }

    fn find(&self, text: &str) -> Option<&(NodeId, Node)> {
        let is = |shown: Option<&str>| shown.is_some_and(|s| s.contains(text));
        let mut nodes = self.nodes.iter();
        nodes.find(|(_, node)| is(node.label()) || is(node.value()))
    }

    /// Envoie une demande à la section, puis affiche l'image suivante.
    fn request(&mut self, app: &mut App, action: Request) {
        let (target_node, _) = *self.find(SECTION).unwrap();
        let request = ActionRequest {
            action,
            target_tree: TreeId::ROOT,
            target_node,
            data: None,
        };
        self.show(app, vec![egui::Event::AccessKitActionRequest(request)]);
        self.show(app, Vec::new());
    }

    fn is_open(&self) -> bool {
        let (_, section) = self.find(SECTION).unwrap();
        let open = section.is_expanded().unwrap();
        assert_eq!(self.find(INSIDE).is_some(), open);
        open
    }
}

fn encrypting(options: Options) -> App {
    App {
        selection: chosen(&["a.txt"]),
        options,
        ..Default::default()
    }
}

#[test]
fn assistive_tools_can_open_and_close_a_section() {
    let mut app = encrypting(Options::default());
    let mut screen = Screen::new(&mut app);
    assert!(!screen.is_open());
    for (action, open) in [
        (Request::Collapse, false),
        (Request::Expand, true),
        (Request::Expand, true),
        (Request::Collapse, false),
        (Request::Click, true),
    ] {
        screen.request(&mut app, action);
        assert_eq!(screen.is_open(), open, "{action:?}");
    }
}

#[test]
fn a_section_stays_still_during_an_operation() {
    let (_sender, updates) = mpsc::channel();
    let mut app = encrypting(Options::default());
    app.worker = Some(Worker::new(updates));
    let mut screen = Screen::new(&mut app);
    screen.request(&mut app, Request::Expand);
    assert!(!screen.is_open());
}

#[test]
fn settings_that_betray_the_size_are_announced() {
    let options = |deniable, reed_solomon, compress| Options {
        deniable,
        reed_solomon,
        compress,
        ..Default::default()
    };
    // Sans déni plausible, l'en-tête dit déjà que le fichier vient de cryptfile.
    for (options, has_dir, expected) in [
        (options(false, true, false), true, None),
        (options(true, false, false), false, None),
        (options(true, false, true), true, None),
        (options(true, true, true), false, Some("Décochez")),
        (options(true, true, false), true, Some("Décochez")),
        (options(true, false, false), true, Some("cochez")),
    ] {
        let clue = options.size_clue(has_dir);
        assert_eq!(clue.is_some(), expected.is_some());
        assert!(
            clue.unwrap_or_default()
                .contains(expected.unwrap_or_default())
        );
    }
}

#[test]
fn the_size_warning_is_shown_and_disappears() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut app = encrypting(Options {
        deniable: true,
        ..Default::default()
    });
    app.selection.add(vec![tmp.path().to_path_buf()]);
    let mut screen = Screen::new(&mut app);
    screen.request(&mut app, Request::Expand);
    assert!(screen.find("peut trahir").is_some());

    app.options.compress = true;
    screen.show(&mut app, Vec::new());
    assert!(screen.find("peut trahir").is_none());
}
