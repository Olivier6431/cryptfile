//! Opérations lancées en arrière-plan.

use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;

use indicatif::ProgressBar;
use zeroize::Zeroizing;

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::decrypt::DecryptConfig;
use cryptfile::pipeline::encrypt::EncryptConfig;
use cryptfile::pipeline::output::{decrypted_path, encrypted_path, is_encrypted};
use cryptfile::util::{fsync_tree, list_files, secure_delete};

use crate::app::{Action, App, Worker};

impl App {
    pub(super) fn launch_worker(&mut self) {
        let path = match self.file.clone() {
            Some(p) => p,
            None => return,
        };
        // La copie du thread de travail est zéroïsée à la fin de l'opération.
        let password = self.password.clone();
        let action = self.action;
        let compress = self.compress;
        let reed_solomon = self.reed_solomon;
        let paranoid = self.paranoid;
        let shred_after = self.shred_after;

        let pb = Arc::new(ProgressBar::hidden());
        pb.set_length(1);
        let pb2 = Arc::clone(&pb);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let r = match action {
                Action::Encrypt => do_encrypt(
                    &path,
                    &password,
                    compress,
                    reed_solomon,
                    paranoid,
                    shred_after,
                    &pb2,
                ),
                Action::Decrypt => do_decrypt(&path, &password, shred_after, &pb2),
                Action::Shred => do_shred(&path, &pb2),
            };
            let _ = tx.send(r.map_err(|e| format!("{e:#}")));
        });

        self.worker = Some(Worker { pb, rx });
        self.status = None;
    }
}

/// Taille de `path`, pour la barre de progression.
fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(1, |m| m.len().max(1))
}

fn do_encrypt(
    path: &Path,
    password: &str,
    compress: bool,
    reed_solomon: bool,
    paranoid: bool,
    shred_after: bool,
    pb: &ProgressBar,
) -> anyhow::Result<String> {
    let mut flags = Flags::empty();
    if compress {
        flags |= Flags::COMPRESSED;
    }
    if reed_solomon {
        flags |= Flags::REED_SOLOMON;
    }
    if paranoid {
        flags |= Flags::PARANOID;
    }

    let config = EncryptConfig {
        password: Zeroizing::new(password.as_bytes().to_vec()),
        flags,
        kdf_params: if paranoid {
            KdfParams::paranoid()
        } else {
            KdfParams::standard()
        },
        ..Default::default()
    };

    if path.is_dir() {
        // Chiffrement fichier par fichier dans le dossier
        let files: Vec<_> = list_files(path)?
            .into_iter()
            .filter(|f| !is_encrypted(f))
            .collect();
        pb.set_length(files.len().max(1) as u64);

        for file in &files {
            encrypt_file(file, &config, shred_after, &ProgressBar::hidden())?;
            pb.inc(1);
        }

        Ok(format!(
            "✓  {} fichier(s) chiffré(s) dans {}",
            files.len(),
            path.file_name().unwrap_or_default().to_string_lossy()
        ))
    } else {
        pb.set_length(file_size(path));
        let output = encrypt_file(path, &config, shred_after, pb)?;
        Ok(format!(
            "✓  Chiffré → {}",
            output.file_name().unwrap_or_default().to_string_lossy()
        ))
    }
}

/// Chiffre un fichier vers `<path>.crypt`. L'original n'est supprimé qu'après
/// avoir vérifié que le fichier chiffré le restitue.
fn encrypt_file(
    path: &Path,
    config: &EncryptConfig,
    shred_after: bool,
    pb: &ProgressBar,
) -> anyhow::Result<PathBuf> {
    let output = encrypted_path(path);
    cryptfile::pipeline::encrypt(path, &output, config, Some(pb))?;
    if shred_after {
        cryptfile::pipeline::verify_encrypted(path, &output, config)?;
        secure_delete(path)?;
    }
    Ok(output)
}

fn do_shred(path: &Path, pb: &ProgressBar) -> anyhow::Result<String> {
    if path.is_dir() {
        let files = list_files(path)?;
        pb.set_length(files.len().max(1) as u64);

        let total = files.len();
        for fp in &files {
            secure_delete(fp)?;
            pb.inc(1);
        }

        Ok(format!(
            "✓  {} fichier(s) supprimé(s) définitivement dans {}",
            total,
            path.file_name().unwrap_or_default().to_string_lossy()
        ))
    } else {
        pb.set_length(file_size(path));
        cryptfile::util::secure_delete_with_progress(path, Some(pb))?;

        Ok(format!(
            "✓  Supprimé définitivement : {}",
            path.file_name().unwrap_or_default().to_string_lossy()
        ))
    }
}

fn do_decrypt(
    path: &Path,
    password: &str,
    shred_after: bool,
    pb: &ProgressBar,
) -> anyhow::Result<String> {
    if path.is_dir() {
        // Déchiffrement de chaque .crypt dans le dossier
        let files: Vec<_> = list_files(path)?
            .into_iter()
            .filter(|f| is_encrypted(f))
            .collect();
        pb.set_length(files.len().max(1) as u64);

        let total = files.len();
        for fp in &files {
            let output = decrypted_path(fp);

            let config = DecryptConfig {
                password: Zeroizing::new(password.as_bytes().to_vec()),
                ..Default::default()
            };
            let file_pb = ProgressBar::hidden();
            cryptfile::pipeline::decrypt::decrypt(fp, &output, &config, Some(&file_pb))?;
            if shred_after {
                fsync_tree(&output)?;
                secure_delete(fp)?;
            }
            pb.inc(1);
        }

        Ok(format!(
            "✓  {} fichier(s) déchiffré(s) dans {}",
            total,
            path.file_name().unwrap_or_default().to_string_lossy()
        ))
    } else {
        pb.set_length(file_size(path));
        let output = decrypted_path(path);

        let config = DecryptConfig {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            ..Default::default()
        };
        cryptfile::pipeline::decrypt::decrypt(path, &output, &config, Some(pb))?;
        if shred_after {
            fsync_tree(&output)?;
            secure_delete(path)?;
        }

        Ok(format!(
            "✓  Déchiffré → {}",
            output.file_name().unwrap_or_default().to_string_lossy()
        ))
    }
}
