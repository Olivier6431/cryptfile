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
mod section;
mod selection;
mod widgets;
mod window;
mod worker;

use std::alloc::System;

use eframe::egui;
use zeroizing_alloc::ZeroAlloc;

/// Efface toute mémoire rendue. gzip, tar et l'interface manipulent du contenu en clair
/// ou le mot de passe dans leurs propres tampons, hors de portée de `Zeroizing`.
#[global_allocator]
static ALLOCATOR: ZeroAlloc<System> = ZeroAlloc(System);

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("cryptfile")
            .with_inner_size(window::SIZE)
            .with_min_inner_size(window::MIN_SIZE),
        ..Default::default()
    };
    eframe::run_native(
        "cryptfile",
        options,
        Box::new(|_cc| Ok(Box::new(app::App::default()))),
    )
}
