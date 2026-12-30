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
use cryptfile::util::{crypto_shred, secure_delete};

use crate::app::{Action, App, Worker};

impl App {
    pub(super) fn launch_worker(&mut self) {
        let path = match self.file.clone() {
            Some(p) => p,
            None => return,
        };
        // La copie du thread de travail est zéroïsée à la fin de l'opération.
        let password = Zeroizing::new(self.password.clone());
        let action = self.action;
        let compress = self.compress;
        let reed_solomon = self.reed_solomon;
        let paranoid = self.paranoid;
        let shred_after = self.shred_after;
        let use_crypto_shred = self.crypto_shred;

        // Longueur de la barre = nb de fichiers si dossier, sinon taille en octets
        let pb_len = if path.is_dir() {
            walkdir::WalkDir::new(&path)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .filter(|e| {
                    let s = e.path().to_string_lossy().into_owned();
                    match action {
                        Action::Encrypt => !s.ends_with(".crypt"),
                        Action::Decrypt => s.ends_with(".crypt"),
                        Action::Shred => true,
                    }
                })
                .count() as u64
        } else {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(1);
            if action == Action::Shred && use_crypto_shred {
                size.saturating_mul(2)
            } else {
                size
            }
        };

        let pb = Arc::new(ProgressBar::hidden());
        pb.set_length(pb_len.max(1));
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
                Action::Shred => do_shred(&path, use_crypto_shred, &pb2),
            };
            let _ = tx.send(r.map_err(|e| format!("{e:#}")));
        });

        self.worker = Some(Worker { pb, rx });
        self.status = None;
    }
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

    if path.is_dir() {
        // Chiffrement fichier par fichier dans le dossier
        let files: Vec<_> = walkdir::WalkDir::new(path)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| !e.path().to_string_lossy().ends_with(".crypt"))
            .collect();

        let total = files.len();
        for entry in &files {
            let fp = entry.path();
            let mut out = fp.as_os_str().to_owned();
            out.push(".crypt");
            let output = PathBuf::from(out);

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
            let file_pb = ProgressBar::hidden();
            cryptfile::pipeline::encrypt::encrypt(fp, &output, &config, Some(&file_pb))?;
            if shred_after {
                secure_delete(fp)?;
            }
            pb.inc(1);
        }

        Ok(format!(
            "✓  {} fichier(s) chiffré(s) dans {}",
            total,
            path.file_name().unwrap_or_default().to_string_lossy()
        ))
    } else {
        let mut out = path.as_os_str().to_owned();
        out.push(".crypt");
        let output = PathBuf::from(out);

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
        cryptfile::pipeline::encrypt::encrypt(path, &output, &config, Some(pb))?;
        if shred_after {
            secure_delete(path)?;
        }

        Ok(format!(
            "✓  Chiffré → {}",
            output.file_name().unwrap_or_default().to_string_lossy()
        ))
    }
}

fn do_shred(path: &Path, use_crypto: bool, pb: &ProgressBar) -> anyhow::Result<String> {
    if path.is_dir() {
        let files: Vec<_> = walkdir::WalkDir::new(path)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .collect();

        let total = files.len();
        for entry in &files {
            let fp = entry.path();
            if use_crypto {
                crypto_shred(fp)?;
            } else {
                secure_delete(fp)?;
            }
            pb.inc(1);
        }

        Ok(format!(
            "✓  {} fichier(s) supprimé(s) définitivement dans {}",
            total,
            path.file_name().unwrap_or_default().to_string_lossy()
        ))
    } else {
        if use_crypto {
            cryptfile::util::crypto_shred_with_progress(path, Some(pb))?;
        } else {
            cryptfile::util::secure_delete_with_progress(path, Some(pb))?;
        }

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
        let files: Vec<_> = walkdir::WalkDir::new(path)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().to_string_lossy().ends_with(".crypt"))
            .collect();

        let total = files.len();
        for entry in &files {
            let fp = entry.path();
            let name = fp.as_os_str().to_string_lossy();
            let output = PathBuf::from(name.strip_suffix(".crypt").unwrap().to_string());

            let config = DecryptConfig {
                password: Zeroizing::new(password.as_bytes().to_vec()),
                ..Default::default()
            };
            let file_pb = ProgressBar::hidden();
            cryptfile::pipeline::decrypt::decrypt(fp, &output, &config, Some(&file_pb))?;
            if shred_after {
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
        let name = path.as_os_str().to_string_lossy();
        let output = if let Some(s) = name.strip_suffix(".crypt") {
            PathBuf::from(s.to_string())
        } else {
            path.with_extension("dec")
        };

        let config = DecryptConfig {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            ..Default::default()
        };
        cryptfile::pipeline::decrypt::decrypt(path, &output, &config, Some(pb))?;
        if shred_after {
            secure_delete(path)?;
        }

        Ok(format!(
            "✓  Déchiffré → {}",
            output.file_name().unwrap_or_default().to_string_lossy()
        ))
    }
}
