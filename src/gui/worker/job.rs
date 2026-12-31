//! Traitement d'un élément choisi.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::output::{decrypted_path, encrypted_path, ensure_available, is_encrypted};
use cryptfile::pipeline::{
    DecryptConfig, EncryptConfig, decrypt, encrypt, encrypt_dir, ensure_keyfiles_outside,
    verify_encrypted,
};
use cryptfile::util::{
    Cancel, Cancelled, Leftover, fsync_tree, is_cancelled, list_files, remove_empty_tree,
    secure_delete, secure_delete_with_progress,
};

use super::planned_output;
use crate::app::Action;
use crate::options::Options;
use crate::widgets::name;

/// Nombre d'erreurs détaillées pour un même dossier.
const SHOWN_ERRORS: usize = 5;

/// Demande figée au lancement : l'interface peut changer pendant l'opération.
pub(super) struct Job {
    pub(super) path: PathBuf,
    pub(super) action: Action,
    /// Copie zéroïsée à la fin de l'opération.
    pub(super) password: Zeroizing<String>,
    pub(super) options: Options,
    pub(super) cancel: Cancel,
    /// Fichiers réparés pendant le déchiffrement, tous éléments confondus.
    pub(super) repaired: RefCell<Vec<String>>,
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
            Action::Shred => self.shred(pb),
        }
    }

    /// Texte de l'erreur à afficher.
    pub(super) fn message(&self, error: &anyhow::Error) -> String {
        // Une annulation ne montre pas l'étape interrompue, sauf s'il en reste
        // quelque chose.
        if is_cancelled(error) && !error.is::<Leftover>() {
            return "Annulé, rien n'a été modifié.".into();
        }
        format!("{error:#}")
    }

    /// Erreur au milieu d'un dossier traité fichier par fichier.
    fn stopped(&self, error: anyhow::Error, done: usize, total: usize) -> anyhow::Error {
        if done == 0 || !is_cancelled(&error) {
            return error;
        }
        let text = format!("Annulé : {done} fichier(s) déjà traité(s) sur {total}.");
        Leftover(text).into()
    }

    /// Vérifie `output` avant la suppression de `source`.
    pub(super) fn verify(
        &self,
        source: &Path,
        output: &Path,
        config: &EncryptConfig,
    ) -> Result<()> {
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
        self.check_keyfiles()?;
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
            self.verify(path, &output, &config)?;
            if path.is_dir() {
                for file in list_files(path)? {
                    secure_delete(&file)?;
                }
                std::fs::remove_dir_all(path)
                    .with_context(|| format!("Suppression du dossier : {}", path.display()))?;
            } else {
                secure_delete(path)?;
            }
        }
        Ok(format!("Chiffré : {}", name(&output)))
    }

    /// Chiffre chaque fichier du dossier séparément, sur place.
    fn encrypt_each(&self, pb: &ProgressBar) -> Result<String> {
        self.check_keyfiles()?;
        let config = self.encrypt_config();
        let mut files = list_files(&self.path)?;
        files.retain(|f| !is_encrypted(f));
        // Tout vérifier d'abord, pour ne pas s'arrêter au milieu du dossier.
        for file in &files {
            ensure_available(&encrypted_path(file), false)?;
        }

        pb.set_length(files.len().max(1) as u64);
        for (done, file) in files.iter().enumerate() {
            self.encrypt_in_place(file, &config)
                .map_err(|e| self.stopped(e, done, files.len()))?;
            pb.inc(1);
        }
        let folder = name(&self.path);
        Ok(format!(
            "{} fichier(s) chiffré(s) dans {folder}",
            files.len()
        ))
    }

    fn encrypt_in_place(&self, file: &Path, config: &EncryptConfig) -> Result<()> {
        let output = encrypted_path(file);
        encrypt(file, &output, config, None)?;
        if self.options.shred_after {
            self.verify(file, &output, config)?;
            secure_delete(file)?;
        }
        Ok(())
    }

    /// Refuse de supprimer un keyfile avec l'original.
    fn check_keyfiles(&self) -> Result<()> {
        if self.options.shred_after {
            ensure_keyfiles_outside(&self.path, &self.options.keyfiles)?;
        }
        Ok(())
    }

    fn decrypt_one(&self, path: &Path, output: &Path, pb: &ProgressBar) -> Result<()> {
        let config = DecryptConfig {
            password: Zeroizing::new(self.password.as_bytes().to_vec()),
            keyfiles: self.options.keyfiles.clone(),
            cancel: self.cancel.clone(),
            ..Default::default()
        };
        if decrypt(path, output, &config, Some(pb))? > 0 {
            self.repaired.borrow_mut().push(name(path));
        }
        if self.options.shred_after {
            fsync_tree(output)?;
            secure_delete(path)?;
        }
        Ok(())
    }

    /// Déchiffre sur place chaque fichier `.crypt` du dossier.
    fn decrypt_each(&self, pb: &ProgressBar) -> Result<String> {
        let mut files = list_files(&self.path)?;
        files.retain(|f| is_encrypted(f));
        for file in &files {
            ensure_available(&decrypted_path(file), false)?;
        }

        pb.set_length(files.len().max(1) as u64);
        for (done, file) in files.iter().enumerate() {
            self.decrypt_one(file, &decrypted_path(file), &ProgressBar::hidden())
                .map_err(|e| self.stopped(e, done, files.len()))?;
            pb.inc(1);
        }
        let folder = name(&self.path);
        Ok(format!(
            "{} fichier(s) déchiffré(s) dans {folder}",
            files.len()
        ))
    }

    fn shred(&self, pb: &ProgressBar) -> Result<String> {
        let name = name(&self.path);
        if !self.path.is_dir() {
            pb.set_length(file_size(&self.path));
            secure_delete_with_progress(&self.path, Some(pb))?;
            return Ok(format!("Supprimé définitivement : {name}"));
        }
        let files = list_files(&self.path)?;
        pb.set_length(files.len().max(1) as u64);
        let mut errors = Vec::new();
        let mut processed = 0;
        // Un fichier bloqué n'empêche pas de supprimer les autres.
        for file in &files {
            // Jamais au milieu d'un fichier : il serait déjà détruit en partie.
            if self.cancel.is_requested() {
                break;
            }
            if let Err(e) = secure_delete(file) {
                errors.push(format!("{} : {e:#}", file.display()));
            }
            processed += 1;
            pb.inc(1);
        }
        let left = files.len() - processed;
        if left > 0 && processed == 0 {
            return Err(Cancelled.into());
        }
        if left > 0 || !errors.is_empty() {
            let failed = errors.len();
            let mut text = format!("{} fichier(s) supprimé(s)", processed - failed);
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
