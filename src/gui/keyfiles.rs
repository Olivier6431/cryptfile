//! Choix et création des keyfiles, par glisser-déposer.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use eframe::egui;

use cryptfile::crypto::keyfile::generate_keyfile;

use crate::app::{Action, App};
use crate::options::{hint, warning};

/// Ce que représente le prochain élément déposé, à la place du fichier à traiter.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum KeyfileDrop {
    /// Un keyfile existant.
    Add,
    /// Le dossier où créer un keyfile.
    CreateIn,
}

impl KeyfileDrop {
    pub(super) fn instruction(self) -> &'static str {
        match self {
            Self::Add => "Glissez le keyfile ici",
            Self::CreateIn => "Glissez le dossier où créer le keyfile",
        }
    }
}

impl App {
    pub(super) fn ui_keyfiles(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Keyfiles (facultatif) :");
            if self.keyfile_drop.is_some() {
                if ui.button("Annuler").clicked() {
                    self.keyfile_drop = None;
                }
                return;
            }
            if ui.button("➕  Ajouter").clicked() {
                self.keyfile_drop = Some(KeyfileDrop::Add);
            }
            if self.action == Action::Encrypt && ui.button("🎲  Créer").clicked() {
                self.keyfile_drop = Some(KeyfileDrop::CreateIn);
            }
        });
        if self.keyfile_drop == Some(KeyfileDrop::CreateIn) {
            hint(
                ui,
                "Glissez un dossier dans la fenêtre, sur une clé USB par exemple.",
            );
        }

        let mut removed = None;
        for (i, keyfile) in self.options.keyfiles.iter().enumerate() {
            ui.horizontal(|ui| {
                let name = keyfile.file_name().unwrap_or_default().to_string_lossy();
                ui.label(format!("{}.  {name}", i + 1))
                    .on_hover_text(keyfile.display().to_string());
                if ui.small_button("Retirer").clicked() {
                    removed = Some(i);
                }
            });
        }
        if let Some(i) = removed {
            self.options.keyfiles.remove(i);
        }

        let several = self.options.keyfiles.len() > 1;
        match self.action {
            Action::Encrypt if !self.options.keyfiles.is_empty() => {
                if several {
                    ui.checkbox(
                        &mut self.options.keyfile_ordered,
                        "L'ordre des keyfiles compte",
                    );
                }
                warning(
                    ui,
                    "⚠  Un keyfile perdu rend le fichier irrécupérable : gardez-en une copie.",
                );
            }
            Action::Decrypt if several => {
                hint(ui, "Gardez l'ordre utilisé au chiffrement, s'il comptait.");
            }
            _ => {}
        }
    }

    /// Traite les éléments déposés pendant l'ajout ou la création d'un keyfile.
    pub(super) fn drop_keyfiles(&mut self, drop: KeyfileDrop, paths: Vec<PathBuf>) {
        self.keyfile_drop = None;
        match drop {
            KeyfileDrop::Add => {
                for path in paths {
                    if !path.is_dir() && !self.options.keyfiles.contains(&path) {
                        self.options.keyfiles.push(path);
                    }
                }
            }
            KeyfileDrop::CreateIn => {
                let created = self.create_keyfile(&paths);
                self.status = Some(created.map_err(|e| format!("{e:#}")));
            }
        }
    }

    fn create_keyfile(&mut self, dropped: &[PathBuf]) -> Result<String> {
        let dir = dropped
            .first()
            .filter(|p| p.is_dir())
            .context("Glissez un dossier, pas un fichier, pour y créer le keyfile")?;
        if let Some(source) = &self.file {
            ensure_outside(source, dir)?;
        }
        let path = generate_keyfile(dir)?;
        let message = format!(
            "✔  Keyfile créé : {}\nFaites-en une copie, et ne la gardez pas avec le fichier chiffré.",
            path.display()
        );
        self.options.keyfiles.push(path);
        Ok(message)
    }
}

/// Un keyfile rangé dans le dossier à chiffrer serait enfermé avec lui.
fn ensure_outside(source: &Path, dir: &Path) -> Result<()> {
    let canonical = |path: &Path| {
        std::fs::canonicalize(path)
            .with_context(|| format!("Impossible d'accéder à : {}", path.display()))
    };
    anyhow::ensure!(
        !canonical(dir)?.starts_with(canonical(source)?),
        "Choisissez un autre dossier : le keyfile serait enfermé dans le dossier à chiffrer"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(file: &Path) -> App {
        App {
            file: Some(file.to_path_buf()),
            ..Default::default()
        }
    }

    #[test]
    fn created_keyfile_is_selected() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut app = app(&tmp.path().join("a.txt"));
        std::fs::write(tmp.path().join("a.txt"), b"x").unwrap();
        app.drop_keyfiles(KeyfileDrop::CreateIn, vec![tmp.path().to_path_buf()]);
        assert!(app.status.unwrap().is_ok());
        assert_eq!(app.options.keyfiles.len(), 1);
        assert!(app.options.keyfiles[0].is_file());
    }

    #[test]
    fn keyfile_is_never_created_inside_the_folder_to_encrypt() {
        let tmp = tempfile::TempDir::new().unwrap();
        let inside = tmp.path().join("sous");
        std::fs::create_dir(&inside).unwrap();
        for dir in [tmp.path(), &inside] {
            let mut app = app(tmp.path());
            app.drop_keyfiles(KeyfileDrop::CreateIn, vec![dir.to_path_buf()]);
            assert!(app.status.unwrap().is_err());
            assert!(app.options.keyfiles.is_empty());
        }
        assert_eq!(std::fs::read_dir(&inside).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }
}
