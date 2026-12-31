//! Déchiffrement d'un fichier, ou de ceux d'un dossier.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::ProgressBar;
use zeroize::Zeroizing;

use cryptfile::crypto::cost::{CostPolicy, HeavyFile};
use cryptfile::pipeline::decrypt::ensure_usual_cost;
use cryptfile::pipeline::output::{decrypted_path, ensure_available, is_encrypted};
use cryptfile::pipeline::{DecryptConfig, decrypt, ensure_can_delete, verify_decrypted};
use cryptfile::util::{Leftover, is_cancelled, list_files, to_u64};

use super::Job;
use crate::heavy::shown_cost;
use crate::widgets::name;

/// Refus d'un dossier qui contient des fichiers trop coûteux à ouvrir.
#[derive(Debug)]
pub(super) struct HeavyFiles(Vec<String>);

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
        let config = self.decrypt_config(path);
        let decrypted = decrypt(path, output, &config, Some(pb));
        self.finish_decryption(path, output, &config, decrypted)
    }

    pub(super) fn decrypt_config(&self, path: &Path) -> DecryptConfig {
        DecryptConfig {
            password: Zeroizing::new(self.password.as_bytes().to_vec()),
            keyfiles: self.options.keyfiles.clone(),
            cost: self.cost_policy(path),
            cancel: self.cancel.clone(),
            ..Default::default()
        }
    }

    /// Conclut le déchiffrement. Le fichier chiffré n'est supprimé qu'après un succès
    /// complet : un résultat à la durabilité incertaine est une erreur.
    pub(in crate::worker) fn finish_decryption(
        &self,
        path: &Path,
        output: &Path,
        config: &DecryptConfig,
        decrypted: Result<usize>,
    ) -> Result<()> {
        let repaired = decrypted.inspect_err(|e| self.note_heavy(path, e))?;
        if repaired > 0 {
            self.repaired.borrow_mut().push(name(path));
        }
        if self.options.shred_after {
            Self::delete_encrypted(path, output, config)?;
        }
        Ok(())
    }

    /// L'accord donné ne vaut que pour ce fichier et le coût affiché.
    fn cost_policy(&self, path: &Path) -> CostPolicy {
        let accepted = self.accepted.iter().find(|(p, _)| p == path);
        accepted.map_or(CostPolicy::Usual, |(_, file)| {
            CostPolicy::Accepted(file.clone())
        })
    }

    /// Retient `path` si `error` vient de son coût, pour demander un accord.
    pub(super) fn note_heavy(&self, path: &Path, error: &anyhow::Error) {
        if let Some(file) = error.downcast_ref::<HeavyFile>() {
            self.refuse(path, file.clone());
        }
    }

    fn refuse(&self, path: &Path, file: HeavyFile) {
        self.refused.borrow_mut().push((path.to_path_buf(), file));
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
        self.refuse_heavy(&files)?;

        pb.set_length(to_u64(files.len().max(1)));
        self.each(&files, "déchiffré(s)", pb, |file| {
            self.decrypt_one(file, &decrypted_path(file), &ProgressBar::hidden())
        })
    }

    /// Nomme tous les fichiers trop coûteux : l'accord demandé porte sur chacun.
    fn refuse_heavy(&self, files: &[PathBuf]) -> Result<(), HeavyFiles> {
        let mut heavy = Vec::new();
        for file in files {
            if let Err(cost) = ensure_usual_cost(file)
                && !self.accepted.iter().any(|(p, c)| p == file && *c == cost)
            {
                let shown = file.strip_prefix(&self.path).unwrap_or(file).display();
                heavy.push(format!("{shown} : {}", shown_cost(&cost)));
                self.refuse(file, cost);
            }
        }
        if heavy.is_empty() {
            return Ok(());
        }
        Err(HeavyFiles(heavy))
    }
}
