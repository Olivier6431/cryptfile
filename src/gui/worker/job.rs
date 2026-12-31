//! Traitement d'un élément choisi.

mod check;
mod decrypt;
mod doubts;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use cryptfile::crypto::cost::HeavyFile;
use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::output::{encrypted_path, ensure_available, is_encrypted};
use cryptfile::pipeline::{
    EncryptConfig, Verified, encrypt, encrypt_dir, ensure_can_delete, ensure_keyfiles_outside,
    verify_encrypted,
};
use cryptfile::util::{
    Cancel, Cancelled, Leftover, is_cancelled, list_files, remove_empty_tree, secure_delete,
    secure_delete_with_progress, to_u64,
};

use doubts::Doubts;

use super::planned_output;
use super::state::Failure;
use crate::app::Action;
use crate::options::Options;
use crate::widgets::name;

/// Nombre d'erreurs détaillées pour un même dossier supprimé.
const SHOWN_ERRORS: usize = 5;

/// Demande figée au lancement : l'interface peut changer pendant l'opération.
pub(super) struct Job {
    pub(super) path: PathBuf,
    pub(super) action: Action,
    /// Copie zéroïsée à la fin de l'opération.
    pub(super) password: Zeroizing<String>,
    pub(super) options: Options,
    pub(super) cancel: Cancel,
    /// Fichiers abîmés, mais réparés pendant la lecture.
    pub(super) repaired: RefCell<Vec<String>>,
    /// Fichiers coûteux que l'utilisateur accepte d'ouvrir, à ce coût précis.
    pub(super) accepted: Vec<(PathBuf, HeavyFile)>,
    /// Fichiers refusés pour leur coût.
    pub(super) refused: RefCell<Vec<(PathBuf, HeavyFile)>>,
}

impl Job {
    pub(super) fn run(&self, pb: &ProgressBar) -> Result<String> {
        let is_dir = self.path.is_dir();
        match self.action {
            Action::Encrypt if is_dir && self.options.per_file => self.encrypt_each(pb),
            Action::Encrypt => self.encrypt_whole(pb),
            Action::Decrypt if is_dir => self.decrypt_each(pb),
            Action::Decrypt => {
                pb.set_length(file_size(&self.path));
                let output = self.output()?;
                self.decrypt_one(&self.path, &output, pb)?;
                Ok(format!("Déchiffré : {}", name(&output)))
            }
            Action::Check => self.check(pb),
            Action::Shred => self.shred(pb),
        }
    }

    /// Erreur à afficher.
    pub(super) fn failure(error: &anyhow::Error) -> Failure {
        // Une annulation ne montre pas l'étape interrompue, sauf s'il en reste
        // quelque chose.
        let harmless = is_cancelled(error) && !error.is::<Leftover>();
        let message = if harmless {
            "Annulé, rien n'a été modifié.".into()
        } else {
            format!("{error:#}")
        };
        Failure { message, harmless }
    }

    /// Erreur au milieu d'un dossier traité fichier par fichier.
    fn stopped(error: anyhow::Error, done: usize, total: usize) -> anyhow::Error {
        if done == 0 || !is_cancelled(&error) {
            return error;
        }
        let text = format!("Annulé : {done} fichier(s) déjà traité(s) sur {total}.");
        Leftover(text).into()
    }

    /// Vérifie `output` avant la suppression de `source`.
    pub(super) fn verify(source: &Path, output: &Path, config: &EncryptConfig) -> Result<Verified> {
        let result = verify_encrypted(source, output, config);
        if result.as_ref().is_err_and(is_cancelled) {
            let text = format!(
                "Annulé pendant la vérification : l'original est gardé, et « {} » aussi.",
                name(output)
            );
            return Err(Leftover(text).into());
        }
        result
    }

    /// Supprime `source`, vérifiée, sans toucher à ce qui a changé depuis.
    pub(super) fn delete_source(
        source: &Path,
        output: &Path,
        config: &EncryptConfig,
    ) -> Result<()> {
        Self::verify(source, output, config)?
            .delete_source()
            .with_context(|| {
                format!(
                    "« {} » est complet, mais l'original n'est pas entièrement supprimé",
                    name(output)
                )
            })
    }

    fn output(&self) -> Result<PathBuf> {
        planned_output(&self.path, self.action, &self.options).context("Aucune sortie prévue")
    }

    pub(super) fn encrypt_config(&self) -> EncryptConfig {
        let options = &self.options;
        // Avec un seul keyfile, l'ordre n'a pas de sens.
        let ordered = options.keyfile_ordered && options.keyfiles.len() > 1;
        let mut flags = Flags::empty();
        flags.set(Flags::COMPRESSED, options.compress);
        flags.set(Flags::REED_SOLOMON, options.reed_solomon);
        flags.set(Flags::PARANOID, options.paranoid);
        flags.set(Flags::PADDED, options.pad);
        flags.set(Flags::KEYFILE, !options.keyfiles.is_empty());
        flags.set(Flags::KEYFILE_ORDERED, ordered);
        EncryptConfig {
            password: Zeroizing::new(self.password.as_bytes().to_vec()),
            keyfiles: options.keyfiles.clone(),
            keyfile_ordered: ordered,
            flags,
            kdf_params: if options.paranoid {
                KdfParams::paranoid()
            } else {
                KdfParams::standard()
            },
            deniable: options.deniable,
            cancel: self.cancel.clone(),
            ..Default::default()
        }
    }

    /// Chiffre un fichier, ou un dossier entier, vers un seul fichier.
    ///
    /// L'original n'est supprimé qu'après avoir vérifié que le fichier chiffré
    /// le restitue.
    fn encrypt_whole(&self, pb: &ProgressBar) -> Result<String> {
        let path = &self.path;
        let config = self.encrypt_config();
        self.check_deletion()?;
        let output = self.output()?;

        if path.is_dir() {
            let files = list_files(path)?;
            pb.set_length(files.iter().map(|f| file_size(f)).sum::<u64>().max(1));
            encrypt_dir(path, &output, &config, Some(pb))?;
        } else {
            pb.set_length(file_size(path));
            encrypt(path, &output, &config, Some(pb))?;
        }
        if self.options.shred_after {
            // Une fois commencée, la suppression n'est plus annulable.
            Self::delete_source(path, &output, &config)?;
        }
        Ok(format!("Chiffré : {}", name(&output)))
    }

    /// Chiffre chaque fichier du dossier séparément, sur place.
    fn encrypt_each(&self, pb: &ProgressBar) -> Result<String> {
        self.check_deletion()?;
        let config = self.encrypt_config();
        let mut files = list_files(&self.path)?;
        files.retain(|f| !is_encrypted(f));
        // Tout vérifier d'abord, pour ne pas s'arrêter au milieu du dossier.
        for file in &files {
            ensure_available(&encrypted_path(file), false)?;
        }

        pb.set_length(to_u64(files.len().max(1)));
        self.each(&files, "chiffré(s)", pb, |file| {
            self.encrypt_in_place(file, &config)
        })
    }

    /// Traite `files` un par un, et s'arrête au premier échec.
    fn each(
        &self,
        files: &[PathBuf],
        done: &str,
        pb: &ProgressBar,
        process: impl Fn(&Path) -> Result<()>,
    ) -> Result<String> {
        let mut doubts = Doubts::default();
        let mut processed = 0usize;
        let mut run = || {
            for file in files {
                doubts
                    .set_aside(process(file))
                    .map_err(|e| Self::stopped(e, processed, files.len()))?;
                processed = processed.saturating_add(1);
                pb.inc(1);
            }
            let folder = name(&self.path);
            Ok(format!("{} fichier(s) {done} dans {folder}", files.len()))
        };
        let result = run();
        doubts.conclude(result)
    }

    fn encrypt_in_place(&self, file: &Path, config: &EncryptConfig) -> Result<()> {
        let output = encrypted_path(file);
        encrypt(file, &output, config, None)?;
        if self.options.shred_after {
            Self::delete_source(file, &output, config)?;
        }
        Ok(())
    }

    /// Refuse, avant de commencer, une suppression risquée : système sans verrou,
    /// disque réseau, ou keyfile supprimé avec l'original.
    fn check_deletion(&self) -> Result<()> {
        if self.options.shred_after {
            ensure_can_delete(&self.path)?;
            ensure_keyfiles_outside(&self.path, &self.options.keyfiles)?;
        }
        Ok(())
    }

    fn shred(&self, pb: &ProgressBar) -> Result<String> {
        let name = name(&self.path);
        if !self.path.is_dir() {
            pb.set_length(file_size(&self.path));
            secure_delete_with_progress(&self.path, Some(pb))?;
            return Ok(format!("Supprimé définitivement : {name}"));
        }
        let files = list_files(&self.path)?;
        pb.set_length(to_u64(files.len().max(1)));
        let mut errors = Vec::new();
        let mut processed = 0usize;
        // Un fichier bloqué n'empêche pas de supprimer les autres.
        for file in &files {
            // Jamais au milieu d'un fichier : il serait déjà détruit en partie.
            if self.cancel.is_requested() {
                break;
            }
            if let Err(e) = secure_delete(file) {
                errors.push(format!("{} : {e:#}", file.display()));
            }
            processed = processed.saturating_add(1);
            pb.inc(1);
        }
        let left = files.len().saturating_sub(processed);
        if left > 0 && processed == 0 {
            return Err(Cancelled.into());
        }
        if left > 0 || !errors.is_empty() {
            let failed = errors.len();
            let mut text = format!(
                "{} fichier(s) supprimé(s)",
                processed.saturating_sub(failed)
            );
            if left > 0 {
                text = format!("Annulé : {text}, {left} gardé(s)");
            }
            if failed > 0 {
                errors.truncate(SHOWN_ERRORS);
                text = format!(
                    "{text}, {failed} en échec. Par exemple :\n{}",
                    errors.join("\n")
                );
            }
            return Err(Leftover(text).into());
        }
        remove_empty_tree(&self.path)?;
        Ok(format!(
            "Supprimé définitivement : {name}, avec {} fichier(s)",
            files.len()
        ))
    }
}

/// Taille de `path`, pour la barre de progression.
fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(1, |m| m.len().max(1))
}
