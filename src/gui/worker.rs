//! Opérations lancées en arrière-plan.

use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::output::{
    available_path, decrypted_path, encrypted_path, ensure_available, is_encrypted, neutral_path,
};
use cryptfile::pipeline::{
    DecryptConfig, EncryptConfig, decrypt, encrypt, encrypt_dir, ensure_keyfiles_outside,
    verify_encrypted,
};
use cryptfile::util::{fsync_tree, list_files, secure_delete, secure_delete_with_progress};

use crate::app::{Action, App, Worker};
use crate::options::Options;
use crate::widgets::name;

/// Demande figée au lancement : l'interface peut changer pendant l'opération.
struct Job {
    path: PathBuf,
    action: Action,
    /// Copie zéroïsée à la fin de l'opération.
    password: Zeroizing<String>,
    options: Options,
}

impl App {
    pub(super) fn launch_worker(&mut self) {
        let Some(path) = self.file.clone() else {
            return;
        };
        let job = Job {
            path,
            action: self.action,
            password: self.password.clone(),
            options: self.options.clone(),
        };

        let pb = Arc::new(ProgressBar::hidden());
        pb.set_length(1);
        let pb2 = Arc::clone(&pb);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = job.run(&pb2);
            let _ = tx.send(result.map_err(|e| format!("{e:#}")));
        });

        self.worker = Some(Worker { pb, rx });
        self.status = None;
    }
}

impl Job {
    fn run(&self, pb: &ProgressBar) -> Result<String> {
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

    fn output(&self) -> Result<PathBuf> {
        planned_output(&self.path, self.action, &self.options).context("Aucune sortie prévue")
    }

    fn encrypt_config(&self) -> EncryptConfig {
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
            verify_encrypted(path, &output, &config)?;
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
        for file in &files {
            let output = encrypted_path(file);
            encrypt(file, &output, &config, None)?;
            if self.options.shred_after {
                verify_encrypted(file, &output, &config)?;
                secure_delete(file)?;
            }
            pb.inc(1);
        }
        let folder = name(&self.path);
        Ok(format!(
            "{} fichier(s) chiffré(s) dans {folder}",
            files.len()
        ))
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
            ..Default::default()
        };
        decrypt(path, output, &config, Some(pb))?;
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
        for file in &files {
            self.decrypt_one(file, &decrypted_path(file), &ProgressBar::hidden())?;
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
        for file in &files {
            secure_delete(file)?;
            pb.inc(1);
        }
        Ok(format!(
            "{} fichier(s) supprimé(s) définitivement dans {name}",
            files.len()
        ))
    }
}

/// Fichier ou dossier qui sera créé, sous un nom libre.
///
/// `None` si les fichiers d'un dossier sont traités un par un, sur place.
pub(super) fn planned_output(path: &Path, action: Action, options: &Options) -> Option<PathBuf> {
    let is_dir = path.is_dir();
    match action {
        Action::Encrypt if is_dir && options.per_file => None,
        Action::Encrypt if options.deniable => Some(available_path(path, neutral_path)),
        Action::Encrypt => Some(available_path(path, encrypted_path)),
        Action::Decrypt if is_dir => None,
        Action::Decrypt => Some(available_path(&decrypted_path(path), Path::to_path_buf)),
        Action::Shred => None,
    }
}

/// Taille de `path`, pour la barre de progression.
fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(1, |m| m.len().max(1))
}

#[cfg(test)]
mod tests;
