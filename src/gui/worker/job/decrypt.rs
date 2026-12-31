//! Déchiffrement d'un fichier, ou de ceux d'un dossier.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use cryptfile::pipeline::decrypt::ensure_usual_cost;
use cryptfile::pipeline::output::{decrypted_path, ensure_available, is_encrypted};
use cryptfile::pipeline::{DecryptConfig, decrypt, ensure_can_delete, verify_decrypted};
use cryptfile::util::{Leftover, is_cancelled, list_files, to_u64};

use super::Job;
use crate::widgets::name;

/// Refus d'un dossier qui contient des fichiers trop coûteux à ouvrir.
#[derive(Debug)]
pub(in crate::worker) struct HeavyFiles(Vec<String>);

impl fmt::Display for HeavyFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} fichier(s) de ce dossier demandent plus de ressources que cryptfile \
             n'en utilise, et sont peut-être piégés :\n{}",
            self.0.len(),
            self.0.join("\n")
        )
    }
}

impl std::error::Error for HeavyFiles {}

impl Job {
    pub(super) fn decrypt_one(&self, path: &Path, output: &Path, pb: &ProgressBar) -> Result<()> {
        if self.options.shred_after {
            ensure_can_delete(path)?;
        }
        let config = DecryptConfig {
            password: Zeroizing::new(self.password.as_bytes().to_vec()),
            keyfiles: self.options.keyfiles.clone(),
            allow_heavy: self.options.allow_heavy,
            cancel: self.cancel.clone(),
            ..Default::default()
        };
        if decrypt(path, output, &config, Some(pb))? > 0 {
            self.repaired.borrow_mut().push(name(path));
        }
        if self.options.shred_after {
            Self::delete_encrypted(path, output, &config)?;
        }
        Ok(())
    }

    /// Supprime le fichier chiffré, après avoir relu et comparé la sortie.
    pub(in crate::worker) fn delete_encrypted(
        path: &Path,
        output: &Path,
        config: &DecryptConfig,
    ) -> Result<()> {
        let verified = match verify_decrypted(output, path, config) {
            Err(e) if is_cancelled(&e) => {
                let text = format!(
                    "Annulé pendant la vérification : « {} » est déchiffré, et le fichier \
                     chiffré est gardé.",
                    name(output)
                );
                return Err(Leftover(text).into());
            }
            other => other,
        };
        verified
            .and_then(cryptfile::pipeline::Verified::delete_encrypted)
            .with_context(|| {
                format!(
                    "« {} » est déchiffré, mais le fichier chiffré n'est pas supprimé",
                    name(output)
                )
            })
    }

    /// Déchiffre sur place chaque fichier `.crypt` du dossier.
    pub(super) fn decrypt_each(&self, pb: &ProgressBar) -> Result<String> {
        let mut files = list_files(&self.path)?;
        files.retain(|f| is_encrypted(f));
        for file in &files {
            ensure_available(&decrypted_path(file), false)?;
        }
        if !self.options.allow_heavy {
            self.refuse_heavy(&files)?;
        }

        pb.set_length(to_u64(files.len().max(1)));
        for (done, file) in files.iter().enumerate() {
            self.decrypt_one(file, &decrypted_path(file), &ProgressBar::hidden())
                .map_err(|e| Self::stopped(e, done, files.len()))?;
            pb.inc(1);
        }
        let folder = name(&self.path);
        Ok(format!(
            "{} fichier(s) déchiffré(s) dans {folder}",
            files.len()
        ))
    }

    /// Nomme tous les fichiers trop coûteux : l'accord demandé porte sur chacun.
    fn refuse_heavy(&self, files: &[PathBuf]) -> Result<(), HeavyFiles> {
        let mut heavy = Vec::new();
        for file in files {
            if let Err(cost) = ensure_usual_cost(file) {
                let shown = file.strip_prefix(&self.path).unwrap_or(file).display();
                let memory = cost.memory_kib.div_ceil(1024);
                heavy.push(format!(
                    "{shown} : {memory} Mio, {} passe(s)",
                    cost.iterations
                ));
            }
        }
        if heavy.is_empty() {
            return Ok(());
        }
        Err(HeavyFiles(heavy))
    }
}
