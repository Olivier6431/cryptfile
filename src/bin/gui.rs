// Pas de fenêtre console sur Windows.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::thread;

use eframe::egui;
use indicatif::ProgressBar;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::decrypt::DecryptConfig;
use cryptfile::pipeline::encrypt::EncryptConfig;
use cryptfile::util::{secure_delete, crypto_shred};

// ─── Point d'entrée ───────────────────────────────────────────────────────────

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("cryptfile")
            .with_inner_size([460.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native("cryptfile", options, Box::new(|_cc| Ok(Box::new(App::default()))))
}

// ─── État de l'application ────────────────────────────────────────────────────

#[derive(Default, PartialEq, Clone, Copy)]
enum Action {
    #[default]
    Encrypt,
    Decrypt,
    Shred,
}

struct Worker {
    pb: Arc<ProgressBar>,
    rx: mpsc::Receiver<Result<String, String>>,
}

struct App {
    // Fichier déposé
    file: Option<PathBuf>,
    action: Action,

    // Authentification
    password: String,
    password_confirm: String,
    show_password: bool,

    // Options de chiffrement
    compress: bool,
    reed_solomon: bool,
    paranoid: bool,
    shred_after: bool,

    // Options de suppression
    crypto_shred: bool,

    // Générateur de mot de passe
    gen_len: usize,
    gen_symbols: bool,
    generated_password: Option<String>,

    // Worker en cours + dernier résultat
    worker: Option<Worker>,
    status: Option<Result<String, String>>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            file: None,
            action: Action::default(),
            password: String::new(),
            password_confirm: String::new(),
            show_password: false,
            compress: false,
            reed_solomon: false,
            paranoid: false,
            shred_after: false,
            crypto_shred: false,
            gen_len: 20,
            gen_symbols: true,
            generated_password: None,
            worker: None,
            status: None,
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Efface les mots de passe de la mémoire à la fermeture. Limite connue :
        // les widgets egui (TextEdit, presse-papier) peuvent conserver leurs
        // propres copies internes, hors de notre contrôle.
        self.password.zeroize();
        self.password_confirm.zeroize();
        if let Some(ref mut pwd) = self.generated_password {
            pwd.zeroize();
        }
    }
}

// ─── Boucle UI ────────────────────────────────────────────────────────────────

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Interroger le worker
        if let Some(w) = &self.worker {
            if let Ok(result) = w.rx.try_recv() {
                self.status = Some(result);
                self.worker = None;
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
        }

        // Fichier ou dossier glissé-déposé
        ctx.input(|i| {
            if let Some(dropped) = i.raw.dropped_files.first() {
                if let Some(path) = &dropped.path {
                    let is_crypt = path.to_string_lossy().ends_with(".crypt");
                    self.action = if is_crypt { Action::Decrypt } else { Action::Encrypt };
                    self.file = Some(path.clone());
                    self.status = None;
                    // zeroize() écrase le contenu avant de vider (contrairement
                    // à clear(), qui laisse les bytes dans le buffer).
                    self.password.zeroize();
                    self.password_confirm.zeroize();
                    if let Some(ref mut pwd) = self.generated_password {
                        pwd.zeroize();
                    }
                    self.generated_password = None;
                }
            }
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(10.0);
                ui.heading("🔐  cryptfile");
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(12.0);

                self.ui_drop_zone(ui, ctx);
                ui.add_space(14.0);

                if self.file.is_some() {
                    self.ui_controls(ui, ctx);
                }
            });
        });
    }
}

// ─── Widgets ──────────────────────────────────────────────────────────────────

impl App {
    fn ui_drop_zone(&self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let width = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 100.0), egui::Sense::hover());

        let bg = if hovering {
            egui::Color32::from_rgb(15, 35, 65)
        } else {
            egui::Color32::from_gray(22)
        };
        let border_color = if hovering {
            egui::Color32::from_rgb(80, 160, 255)
        } else {
            egui::Color32::from_gray(65)
        };

        ui.painter().rect_filled(rect, 10.0, bg);
        ui.painter().rect_stroke(rect, 10.0, egui::Stroke::new(1.5, border_color));

        let (text, color) = match &self.file {
            Some(p) => {
                let icon = if p.is_dir() { "📁" } else { "📄" };
                let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
                (format!("{icon}  {name}"), egui::Color32::WHITE)
            }
            None => (
                "📂   Glissez un fichier ou un dossier ici".to_owned(),
                egui::Color32::from_gray(130),
            ),
        };
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            text,
            egui::FontId::proportional(16.0),
            color,
        );
    }

    fn ui_controls(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Action
        ui.horizontal(|ui| {
            ui.label("Action :");
            ui.radio_value(&mut self.action, Action::Encrypt, "Chiffrer");
            ui.radio_value(&mut self.action, Action::Decrypt, "Déchiffrer");
            ui.radio_value(&mut self.action, Action::Shred,   "Supprimer");
        });
        ui.add_space(8.0);

        // Mot de passe (pas nécessaire pour la suppression)
        if self.action != Action::Shred {
            ui.horizontal(|ui| {
                ui.label("Mot de passe :");
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show_password)
                        .desired_width(210.0),
                );
                let eye = if self.show_password { "🙈" } else { "👁" };
                if ui.small_button(eye).clicked() {
                    self.show_password = !self.show_password;
                }
            });

            if self.action == Action::Encrypt {
                ui.horizontal(|ui| {
                    ui.label("Confirmer    :");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.password_confirm)
                            .password(!self.show_password)
                            .desired_width(210.0),
                    );
                });
                let mismatch = !self.password_confirm.is_empty()
                    && self.password != self.password_confirm;
                if mismatch {
                    ui.colored_label(
                        egui::Color32::from_rgb(255, 90, 90),
                        "⚠  Les mots de passe ne correspondent pas",
                    );
                }
            }
        }

        // ── Générateur (mode chiffrement seulement) ───────────────────────────
        if self.action == Action::Encrypt {
            ui.add_space(8.0);
            self.ui_generator(ui, ctx);
        }

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);

        // Options
        if self.action == Action::Encrypt {
            ui.checkbox(&mut self.compress, "Compression gzip");
            ui.checkbox(&mut self.reed_solomon, "Reed-Solomon  (correction d'erreurs)");
            ui.checkbox(&mut self.paranoid, "Mode paranoïaque  (AES-256-GCM + XChaCha20)");
            ui.checkbox(&mut self.shred_after, "Supprimer l'original après chiffrement");
            if self.shred_after {
                ui.add_space(2.0);
                ui.colored_label(
                    egui::Color32::from_rgb(255, 180, 50),
                    "⚠  Sans le mot de passe, le contenu sera irrécupérable.",
                );
            }
        } else if self.action == Action::Decrypt {
            ui.checkbox(&mut self.shred_after, "Supprimer le fichier .crypt après déchiffrement");
        } else {
            // Action::Shred
            ui.checkbox(&mut self.crypto_shred,
                "Suppression crypto-sécurisée  (chiffrement paranoïaque + destruction)");
            ui.add_space(2.0);
            if self.crypto_shred {
                ui.colored_label(
                    egui::Color32::from_rgb(255, 180, 50),
                    "⚠  Chiffrement AES-256-GCM + XChaCha20 avec clé aléatoire non mémorisée,\n\
                     puis suppression définitive. Opération irréversible.",
                );
            } else {
                ui.colored_label(
                    egui::Color32::from_gray(160),
                    "ℹ  Écrasement aléatoire + suppression définitive.",
                );
            }
        }
        ui.add_space(12.0);

        // Barre de progression ou bouton
        if let Some(w) = &self.worker {
            let pos   = w.pb.position();
            let total = w.pb.length().unwrap_or(1).max(1);
            ui.add(
                egui::ProgressBar::new(pos as f32 / total as f32)
                    .animate(true)
                    .show_percentage()
                    .desired_width(ui.available_width()),
            );
        } else {
            let ok = match self.action {
                Action::Shred   => true,
                Action::Decrypt => !self.password.is_empty(),
                Action::Encrypt => !self.password.is_empty()
                    && self.password == self.password_confirm,
            };
            let label = match self.action {
                Action::Encrypt => "  Chiffrer  ",
                Action::Decrypt => "  Déchiffrer  ",
                Action::Shred   => "  Supprimer définitivement  ",
            };
            if ui
                .add_enabled(ok, egui::Button::new(egui::RichText::new(label).size(15.0)))
                .clicked()
            {
                self.launch_worker();
            }
        }

        // Résultat
        if let Some(s) = &self.status {
            ui.add_space(10.0);
            match s {
                Ok(msg)  => { ui.colored_label(egui::Color32::from_rgb(100, 220, 100), msg); }
                Err(msg) => { ui.colored_label(egui::Color32::from_rgb(255, 90, 90), msg); }
            }
        }
    }

    fn ui_generator(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::CollapsingHeader::new("🎲  Générateur de mot de passe")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(4.0);

                // Longueur
                ui.horizontal(|ui| {
                    ui.label("Longueur :");
                    ui.add(
                        egui::Slider::new(&mut self.gen_len, 12..=99)
                            .suffix(" caractères"),
                    );
                });

                // Options du charset
                ui.checkbox(&mut self.gen_symbols, "Inclure des symboles  (!@#$%^&*…)");

                // Indicateur de force
                let entropy = password_entropy(self.gen_len, self.gen_symbols);
                let (strength_label, strength_color) = strength_label(entropy);
                ui.horizontal(|ui| {
                    ui.label(format!("Entropie : ~{entropy:.0} bits"));
                    ui.colored_label(strength_color, strength_label);
                });

                ui.add_space(4.0);

                // Bouton générer
                if ui.button("🎲  Générer").clicked() {
                    let pwd = generate_password(self.gen_len, self.gen_symbols);
                    self.password.zeroize();
                    self.password_confirm.zeroize();
                    self.password         = pwd.clone();
                    self.password_confirm = pwd.clone();
                    self.show_password    = true;
                    self.generated_password = Some(pwd);
                }

                // Affichage du mot de passe généré + bouton copier
                if let Some(ref pwd) = self.generated_password.clone() {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut pwd.clone())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(280.0)
                                .interactive(false),
                        );
                        if ui.button("📋  Copier").clicked() {
                            ctx.copy_text(pwd.clone());
                        }
                    });
                    ui.colored_label(
                        egui::Color32::from_gray(140),
                        "↑ Notez ce mot de passe — il ne sera pas stocké.",
                    );
                }
            });
    }

    fn launch_worker(&mut self) {
        let path = match self.file.clone() {
            Some(p) => p,
            None => return,
        };
        // La copie du thread de travail est zéroïsée à la fin de l'opération.
        let password     = Zeroizing::new(self.password.clone());
        let action       = self.action;
        let compress     = self.compress;
        let reed_solomon = self.reed_solomon;
        let paranoid     = self.paranoid;
        let shred_after  = self.shred_after;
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
                        Action::Shred   => true,
                    }
                })
                .count() as u64
        } else {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(1);
            if action == Action::Shred && use_crypto_shred { size.saturating_mul(2) } else { size }
        };

        let pb = Arc::new(ProgressBar::hidden());
        pb.set_length(pb_len.max(1));
        let pb2 = Arc::clone(&pb);

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let r = match action {
                Action::Encrypt => do_encrypt(&path, &password, compress, reed_solomon, paranoid, shred_after, &pb2),
                Action::Decrypt => do_decrypt(&path, &password, shred_after, &pb2),
                Action::Shred   => do_shred(&path, use_crypto_shred, &pb2),
            };
            let _ = tx.send(r.map_err(|e| format!("{e:#}")));
        });

        self.worker = Some(Worker { pb, rx });
        self.status = None;
    }
}

// ─── Générateur de mot de passe ───────────────────────────────────────────────

/// Génère un mot de passe cryptographiquement sûr via OsRng.
///
/// Utilise 2 octets par caractère (u16 % charset_size) pour minimiser
/// le biais modulaire (< 0.004 % avec des charsets de ≤ 100 chars).
fn generate_password(len: usize, symbols: bool) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const DIGITS:  &[u8] = b"0123456789";
    const SYMS:    &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.?";

    let charset: Vec<u8> = if symbols {
        [LETTERS, DIGITS, SYMS].concat()
    } else {
        [LETTERS, DIGITS].concat()
    };

    let mut rng = rand::rngs::OsRng;
    let mut buf = vec![0u8; len * 2];
    rng.fill_bytes(&mut buf);

    buf.chunks_exact(2)
        .map(|b| charset[u16::from_le_bytes([b[0], b[1]]) as usize % charset.len()] as char)
        .collect()
}

/// Entropie en bits : `len × log₂(charset_size)`.
fn password_entropy(len: usize, symbols: bool) -> f64 {
    let charset_size = if symbols { 86.0f64 } else { 62.0f64 };
    len as f64 * charset_size.log2()
}

/// Label de force + couleur associée.
fn strength_label(entropy: f64) -> (&'static str, egui::Color32) {
    match entropy as u32 {
        0..=49  => ("Faible",    egui::Color32::from_rgb(220,  60,  60)),
        50..=69 => ("Moyen",     egui::Color32::from_rgb(220, 140,  40)),
        70..=99 => ("Fort",      egui::Color32::from_rgb(200, 200,  40)),
        _       => ("Très fort", egui::Color32::from_rgb( 80, 200,  80)),
    }
}

// ─── Opérations de fond ───────────────────────────────────────────────────────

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
    if compress     { flags |= Flags::COMPRESSED; }
    if reed_solomon { flags |= Flags::REED_SOLOMON; }
    if paranoid     { flags |= Flags::PARANOID; }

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
                kdf_params: if paranoid { KdfParams::paranoid() } else { KdfParams::standard() },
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
            kdf_params: if paranoid { KdfParams::paranoid() } else { KdfParams::standard() },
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

fn do_shred(
    path: &Path,
    use_crypto: bool,
    pb: &ProgressBar,
) -> anyhow::Result<String> {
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
                keyfiles: vec![],
                keyfile_ordered: false,
            };
            let file_pb = ProgressBar::hidden();
            cryptfile::pipeline::decrypt::decrypt(fp, &output, &config, Some(&file_pb))?;
            if shred_after { secure_delete(fp)?; }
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
            keyfiles: vec![],
            keyfile_ordered: false,
        };
        cryptfile::pipeline::decrypt::decrypt(path, &output, &config, Some(pb))?;
        if shred_after { secure_delete(path)?; }

        Ok(format!(
            "✓  Déchiffré → {}",
            output.file_name().unwrap_or_default().to_string_lossy()
        ))
    }
}
