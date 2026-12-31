//! Choix et création des fichiers-clés (« keyfiles » dans le code).

use std::path::Path;

use anyhow::{Context, Result};
use eframe::egui;

use cryptfile::crypto::keyfile::generate_keyfile;
use cryptfile::format::header::Flags;

use crate::app::{Action, App};
use crate::options::{hint, warning};
use crate::widgets::name;

impl App {
    /// Vrai si l'en-tête du fichier à déchiffrer exige un fichier-clé.
    pub(super) fn needs_keyfile(&self) -> bool {
        self.source_flags
            .is_some_and(|flags| flags.contains(Flags::KEYFILE))
    }

    pub(super) fn ui_keyfiles(&mut self, ui: &mut egui::Ui) {
        let encrypting = self.action == Action::Encrypt;
        if encrypting {
            hint(
                ui,
                "Un fichier exigé en plus du mot de passe, à garder sur une clé USB \
                 par exemple.",
            );
        }

        let mut removed = None;
        for (i, keyfile) in self.options.keyfiles.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(format!("🔑  {}", name(keyfile)))
                    .on_hover_text(keyfile.display().to_string());
                if ui.small_button("Retirer").clicked() {
                    removed = Some(i);
                }
            });
        }
        if let Some(i) = removed {
            self.options.keyfiles.remove(i);
        }

        ui.horizontal(|ui| {
            if encrypting
                && ui.button("Créer un fichier-clé…").clicked()
                && let Some(dir) = rfd::FileDialog::new()
                    .set_title("Où enregistrer le fichier-clé ?")
                    .pick_folder()
            {
                let created = self.create_keyfile(&dir);
                self.keyfile_error = created.err().map(|e| format!("{e:#}"));
            }
            if ui.button("Choisir un fichier-clé…").clicked() {
                let picked = rfd::FileDialog::new().pick_files().unwrap_or_default();
                for path in picked {
                    if !self.options.keyfiles.contains(&path) {
                        self.options.keyfiles.push(path);
                    }
                }
                self.keyfile_error = None;
            }
        });
        if let Some(error) = &self.keyfile_error {
            warning(ui, &format!("⚠  {error}"));
        }

        let several = self.options.keyfiles.len() > 1;
        if encrypting {
            if several {
                ui.checkbox(
                    &mut self.options.keyfile_ordered,
                    "Exiger le même ordre au déchiffrement",
                );
            }
            if !self.options.keyfiles.is_empty() {
                warning(
                    ui,
                    "⚠  Faites-en une copie : s'il est perdu, le contenu l'est aussi.",
                );
            }
        } else if several {
            hint(ui, "Gardez l'ordre utilisé au chiffrement, s'il comptait.");
        }
    }

    fn create_keyfile(&mut self, dir: &Path) -> Result<()> {
        if let Some(source) = &self.file {
            ensure_outside(source, dir)?;
        }
        self.options.keyfiles.push(generate_keyfile(dir)?);
        Ok(())
    }
}

/// Un fichier-clé rangé dans le dossier à chiffrer serait enfermé avec lui.
fn ensure_outside(source: &Path, dir: &Path) -> Result<()> {
    let canonical = |path: &Path| {
        std::fs::canonicalize(path)
            .with_context(|| format!("Impossible d'accéder à : {}", path.display()))
    };
    anyhow::ensure!(
        !canonical(dir)?.starts_with(canonical(source)?),
        "Choisissez un autre endroit : le fichier-clé serait enfermé dans le dossier \
         à chiffrer"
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
        std::fs::write(tmp.path().join("a.txt"), b"x").unwrap();
        let mut app = app(&tmp.path().join("a.txt"));
        app.create_keyfile(tmp.path()).unwrap();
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
            assert!(app.create_keyfile(dir).is_err());
            assert!(app.options.keyfiles.is_empty());
        }
        assert_eq!(std::fs::read_dir(&inside).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }
}
