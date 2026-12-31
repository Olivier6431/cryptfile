//! Déchiffrement d'un fichier, ou de ceux d'un dossier.

use std::path::Path;

use anyhow::Result;
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use cryptfile::pipeline::output::{decrypted_path, ensure_available, is_encrypted};
use cryptfile::pipeline::{DecryptConfig, decrypt};
use cryptfile::util::{fsync_tree, list_files, secure_delete};

use super::Job;
use crate::widgets::name;

impl Job {
    pub(super) fn decrypt_one(&self, path: &Path, output: &Path, pb: &ProgressBar) -> Result<()> {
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
    pub(super) fn decrypt_each(&self, pb: &ProgressBar) -> Result<String> {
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
}
