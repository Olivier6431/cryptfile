//! Interface graphique de cryptfile.

// Pas de fenêtre console sur Windows.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod app;
mod confirm;
mod generator;
mod widgets;
mod worker;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("cryptfile")
            .with_inner_size([460.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native(
        "cryptfile",
        options,
        Box::new(|_cc| Ok(Box::new(app::App::default()))),
    )
}
