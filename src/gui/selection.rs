//! Fichiers et dossiers choisis, et leur liste à l'écran.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use eframe::egui;

use cryptfile::format::header::Flags;
use cryptfile::pipeline::decrypt::read_flags;
use cryptfile::pipeline::output::{interrupted_outputs, is_encrypted};

use crate::app::App;
use crate::widgets::{drop_zone, name};
use crate::window::follow_focus;

pub(super) struct Source {
    pub(super) path: PathBuf,
    pub(super) is_dir: bool,
    /// Options lues dans l'en-tête, s'il est chiffré et reconnaissable.
    flags: Option<Flags>,
}

impl Source {
    fn new(path: PathBuf) -> Self {
        Self {
            is_dir: path.is_dir(),
            flags: read_flags(&path),
            path,
        }
    }

    fn is_encrypted(&self) -> bool {
        self.flags.is_some() || is_encrypted(&self.path)
    }
}

#[derive(Default)]
pub(super) struct Selection {
    sources: Vec<Source>,
    /// Un élément se trouve dans un dossier lui aussi choisi.
    nested: bool,
}

impl Selection {
    /// Ajoute des éléments, sans doublon.
    pub(super) fn add(&mut self, paths: Vec<PathBuf>) {
        let mut known: HashSet<PathBuf> = self.sources.iter().map(|s| s.path.clone()).collect();
        for path in paths {
            if known.insert(path.clone()) {
                self.sources.push(Source::new(path));
            }
        }
        self.update_nested();
    }

    fn remove(&mut self, index: usize) {
        self.sources.remove(index);
        self.update_nested();
    }

    /// Ne garde que les éléments dont l'opération a échoué.
    pub(super) fn keep_failed<T, E>(&mut self, results: &[Result<T, E>]) {
        let mut results = results.iter();
        self.sources
            .retain(|_| results.next().is_none_or(Result::is_err));
        self.update_nested();
    }

    fn update_nested(&mut self) {
        let dirs: HashSet<&Path> = self
            .sources
            .iter()
            .filter(|s| s.is_dir)
            .map(|s| s.path.as_path())
            .collect();
        self.nested = self
            .sources
            .iter()
            .any(|s| s.path.ancestors().skip(1).any(|a| dirs.contains(a)));
    }

    pub(super) fn is_nested(&self) -> bool {
        self.nested
    }

    pub(super) fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.sources.len()
    }

    pub(super) fn paths(&self) -> impl Iterator<Item = &Path> {
        self.sources.iter().map(|s| s.path.as_path())
    }

    /// Dossier qui contient directement tous les éléments, s'il est unique.
    pub(super) fn common_folder(&self) -> Option<&Path> {
        let mut folders = self.paths().map(Path::parent);
        let first = folders.next()??;
        folders.all(|f| f == Some(first)).then_some(first)
    }

    /// L'élément choisi, s'il est seul.
    pub(super) fn single(&self) -> Option<&Source> {
        match self.sources.as_slice() {
            [source] => Some(source),
            _ => None,
        }
    }

    pub(super) fn has_dir(&self) -> bool {
        self.sources.iter().any(|s| s.is_dir)
    }

    pub(super) fn all_encrypted(&self) -> bool {
        self.sources.iter().all(Source::is_encrypted)
    }

    /// Des fichiers chiffrés et d'autres éléments sont choisis ensemble.
    pub(super) fn is_mixed(&self) -> bool {
        !self.all_encrypted() && self.sources.iter().any(Source::is_encrypted)
    }

    /// Vrai si l'en-tête d'un des fichiers exige un fichier-clé.
    pub(super) fn needs_keyfile(&self) -> bool {
        let mut flags = self.sources.iter().filter_map(|s| s.flags);
        flags.any(|f| f.contains(Flags::KEYFILE))
    }

    /// Fichiers temporaires présents à côté des éléments, ou dans les dossiers choisis.
    pub(super) fn interrupted_outputs(&self) -> Vec<PathBuf> {
        let parents = self.sources.iter().filter_map(|s| s.path.parent());
        let dirs = self.sources.iter().filter(|s| s.is_dir);
        let folders: BTreeSet<&Path> = parents
            .map(|p| {
                if p.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    p
                }
            })
            .chain(dirs.map(|s| s.path.as_path()))
            .collect();
        folders.into_iter().flat_map(interrupted_outputs).collect()
    }

    /// Vrai si l'en-tête d'un des éléments n'est pas lisible.
    pub(super) fn has_unknown(&self) -> bool {
        self.sources.iter().any(|s| s.flags.is_none())
    }
}

impl App {
    /// Affiche ce qui est choisi. Avec plusieurs éléments, chacun est retirable.
    pub(super) fn ui_selection(&mut self, ui: &mut egui::Ui) {
        let label = |s: &Source| {
            let icon = if s.is_dir { "📁" } else { "📄" };
            format!("{icon}   {}", name(&s.path))
        };
        if let Some(source) = self.selection.single() {
            drop_zone(ui, &label(source), 64.0);
            return;
        }

        let count = self.selection.len();
        drop_zone(ui, &format!("{count} éléments choisis"), 44.0);
        ui.add_space(4.0);
        let mut removed = None;
        let row_height = ui.spacing().interact_size.y;
        egui::ScrollArea::vertical()
            .id_salt("elements choisis")
            .max_height(110.0)
            .auto_shrink([false, true])
            .show_rows(ui, row_height, count, |ui, rows| {
                for i in rows {
                    let Some(source) = self.selection.sources.get(i) else {
                        continue;
                    };
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(self.worker.is_none(), egui::Button::new("Retirer"))
                            .clicked()
                        {
                            removed = Some(i);
                        }
                        ui.add(egui::Label::new(label(source)).truncate())
                            .on_hover_text(source.path.display().to_string());
                    });
                }
                follow_focus(ui);
            });
        if let Some(i) = removed {
            self.selection.remove(i);
            self.report = None;
            self.heavy.keep_only(&self.selection);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selection(paths: &[&Path]) -> Selection {
        let mut selection = Selection::default();
        selection.add(paths.iter().map(|p| p.to_path_buf()).collect());
        selection
    }

    #[test]
    fn duplicates_are_ignored_and_nested_paths_detected() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (dir, file) = (tmp.path().join("d"), tmp.path().join("d").join("a"));
        // Même début de nom, mais pas dans le dossier.
        let sibling = tmp.path().join("d2");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, b"a").unwrap();

        let mut selection = selection(&[&dir, &sibling, &dir]);
        assert_eq!(selection.len(), 2);
        assert!(!selection.is_nested());
        selection.add(vec![file]);
        assert!(selection.is_nested());
        selection.remove(0);
        assert!(!selection.is_nested());
    }

    #[test]
    fn encrypted_and_plain_files_together_are_detected() {
        let (plain, encrypted) = (Path::new("a.txt"), Path::new("b.txt.crypt"));
        assert!(!selection(&[plain]).is_mixed());
        assert!(!selection(&[encrypted]).is_mixed());
        assert!(selection(&[plain, encrypted]).is_mixed());
    }

    #[test]
    fn only_failed_elements_are_kept() {
        let paths = [Path::new("a"), Path::new("b"), Path::new("c")];
        let mut selection = selection(&paths);
        selection.keep_failed(&[Ok(()), Err(()), Ok(())]);
        assert_eq!(selection.paths().collect::<Vec<_>>(), [Path::new("b")]);
    }
}
