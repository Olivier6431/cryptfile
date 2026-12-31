//! Interface graphique de cryptfile.

// Pas de fenêtre console sur Windows.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
// Interdit hors des tests : une donnée lue ne doit jamais faire planter.
#![cfg_attr(not(test), warn(clippy::unwrap_used))]

mod app;
mod confirm;
mod generator;
mod heavy;
mod keyfiles;
mod options;
mod password;
mod report;
mod selection;
mod widgets;
mod worker;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("cryptfile")
            .with_inner_size([460.0, 720.0]),
        ..Default::default()
    };
    eframe::run_native(
        "cryptfile",
        options,
        Box::new(|_cc| Ok(Box::new(app::App::default()))),
    )
}
