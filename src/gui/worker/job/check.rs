//! Vérification d'un fichier chiffré, ou de ceux d'un dossier, sans rien écrire.

use std::path::Path;

use anyhow::Result;
use indicatif::ProgressBar;

use cryptfile::pipeline::output::is_encrypted;
use cryptfile::pipeline::{Integrity, Unreadable, check_integrity};
use cryptfile::util::{Cancelled, Leftover, is_cancelled, list_files, to_u64};

use super::{Job, file_size};
use crate::widgets::name;

/// Nombre de fichiers détaillés pour un même dossier : assez pour savoir lesquels
/// remplacer, sans ralentir l'affichage.
const SHOWN: usize = 100;

impl Job {
    pub(super) fn check(&self, pb: &ProgressBar) -> Result<String> {
        if self.path.is_dir() {
            return self.check_each(pb);
        }
        pb.set_length(file_size(&self.path));
        let shown = name(&self.path);
        Ok(match self.check_one(&self.path, &shown, pb)? {
            Integrity::Intact => format!("Intact : {shown}"),
            Integrity::Repairable { .. } => format!("Abîmé, mais réparable : {shown}"),
        })
    }

    /// `shown` : nom affiché si le fichier est abîmé.
    fn check_one(&self, path: &Path, shown: &str, pb: &ProgressBar) -> Result<Integrity> {
        let result = check_integrity(path, &self.decrypt_config(path), Some(pb));
        match result {
            Ok(found) => {
                if found != Integrity::Intact {
                    self.repaired.borrow_mut().push(shown.into());
                }
                Ok(found)
            }
            Err(e) if is_cancelled(&e) || e.is::<Unreadable>() => Err(e),
            // Un mauvais mot de passe, par exemple, ne dit rien de l'état du fichier.
            Err(e) => {
                self.note_heavy(path, &e);
                Err(e.context("Vérification impossible"))
            }
        }
    }

    /// Vérifie chaque fichier `.crypt` du dossier. Un échec n'arrête pas les autres.
    fn check_each(&self, pb: &ProgressBar) -> Result<String> {
        let folder = name(&self.path);
        let mut files = list_files(&self.path)?;
        files.retain(|f| is_encrypted(f));
        // Sinon, « tout est intact » serait trompeur.
        anyhow::ensure!(
            !files.is_empty(),
            "Aucun fichier .crypt à vérifier dans ce dossier"
        );

        pb.set_length(to_u64(files.len()));
        let mut errors = Vec::new();
        let mut checked = 0usize;
        for file in &files {
            let shown = file.strip_prefix(&self.path).unwrap_or(file).display();
            let shown = shown.to_string();
            match self.check_one(file, &shown, &ProgressBar::hidden()) {
                Err(e) if is_cancelled(&e) => break,
                Err(e) => errors.push(format!("{shown} : {e:#}")),
                Ok(_) => {}
            }
            checked = checked.saturating_add(1);
            pb.inc(1);
        }

        let cancelled = checked < files.len();
        if cancelled && checked == 0 {
            return Err(Cancelled.into());
        }
        if !cancelled && errors.is_empty() {
            return Ok(format!("{checked} fichier(s) lisible(s) dans {folder}"));
        }
        Err(Leftover(summary(checked, files.len(), errors)).into())
    }
}

/// Bilan d'un dossier annulé, ou dont des fichiers n'ont pas pu être vérifiés.
fn summary(checked: usize, total: usize, mut errors: Vec<String>) -> String {
    let failed = errors.len();
    let mut text = if checked < total {
        format!("Annulé : {checked} fichier(s) vérifié(s) sur {total}")
    } else {
        format!("{total} fichier(s) vérifié(s)")
    };
    if failed == 0 {
        text.push_str(", tous lisibles.");
        return text;
    }
    errors.truncate(SHOWN);
    text = format!("{text}, {failed} en échec :\n{}", errors.join("\n"));
    let others = failed.saturating_sub(SHOWN);
    if others > 0 {
        text = format!("{text}\net {others} autres");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_never_hides_a_failure() {
        let errors = |n: usize| (0..n).map(|i| format!("f{i}")).collect();
        assert_eq!(
            summary(2, 5, errors(0)),
            "Annulé : 2 fichier(s) vérifié(s) sur 5, tous lisibles."
        );
        assert!(summary(2, 5, errors(1)).ends_with("1 en échec :\nf0"));
        let long = summary(200, 200, errors(150));
        assert!(long.starts_with("200 fichier(s) vérifié(s), 150 en échec"));
        assert!(long.contains("\nf99\n") && long.ends_with("et 50 autres"));
    }
}
