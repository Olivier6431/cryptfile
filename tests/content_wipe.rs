//! Le contenu des fichiers ne doit pas rester dans la mémoire rendue.
//!
//! Un allocateur espion cherche un texte connu dans chaque bloc rendu au système. Le
//! programme utilise `ZeroAlloc`, essayé ici : sans lui, les tampons de gzip, de tar et
//! de la bibliothèque standard gardent du contenu.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use cryptfile::crypto::kdf::KdfParams;
use cryptfile::format::header::Flags;
use cryptfile::pipeline::{DecryptConfig, EncryptConfig, decrypt, encrypt, encrypt_dir};
use cryptfile::pipeline::{check_integrity, verify_decrypted, verify_encrypted};
use tempfile::TempDir;
use zeroize::Zeroizing;
use zeroizing_alloc::ZeroAlloc;

const MARK: [u8; 16] = *b"SECRET-a-trouver";

/// Taille d'un bloc de contenu : au-delà, la bibliothèque l'efface elle-même.
const BLOCK: usize = 1024 * 1024;

static WATCHING: AtomicBool = AtomicBool::new(false);
static WIPING: AtomicBool = AtomicBool::new(false);
static SMALL_LEAKS: AtomicUsize = AtomicUsize::new(0);
static BLOCK_LEAKS: AtomicUsize = AtomicUsize::new(0);

struct Spy;

// SAFETY : tout est délégué à `System`. `dealloc` lit un bloc encore valide, mis à
// zéro à sa création, sans allouer.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.load(SeqCst) {
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if contains_mark(bytes) {
                let counter = if bytes.len() >= BLOCK {
                    &BLOCK_LEAKS
                } else {
                    &SMALL_LEAKS
                };
                counter.fetch_add(1, SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn contains_mark(mut bytes: &[u8]) -> bool {
    // Le premier octet écarte presque tout : un essai non optimisé reste rapide.
    while let Some(start) = bytes.iter().position(|&b| b == MARK[0]) {
        if bytes[start..].starts_with(&MARK) {
            return true;
        }
        bytes = &bytes[start + 1..];
    }
    false
}

/// Passe par `ZeroAlloc`, ou non.
struct Switch;

// SAFETY : les deux chemins délèguent au même allocateur, avec les mêmes arguments.
unsafe impl GlobalAlloc for Switch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { Spy.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WIPING.load(SeqCst) {
            unsafe { ZeroAlloc(Spy).dealloc(ptr, layout) }
        } else {
            unsafe { Spy.dealloc(ptr, layout) }
        }
    }
}

#[global_allocator]
static ALLOCATOR: Switch = Switch;

/// Chiffre, vérifie et déchiffre un fichier et un dossier.
fn work(root: &Path, flags: Flags) {
    let path = |name: &str| root.join(name);
    let config = EncryptConfig {
        password: Zeroizing::new(b"motdepasse".to_vec()),
        flags,
        kdf_params: KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        },
        ..Default::default()
    };
    let decryption = DecryptConfig {
        password: config.password.clone(),
        ..Default::default()
    };
    let (file, dir, enc, out) = (path("d/a"), path("d"), path("enc"), path("out"));
    for source in [file, dir] {
        if source.is_dir() {
            encrypt_dir(&source, &enc, &config, None).unwrap();
        } else {
            encrypt(&source, &enc, &config, None).unwrap();
        }
        verify_encrypted(&source, &enc, &config).unwrap();
        check_integrity(&enc, &decryption, None).unwrap();
        decrypt(&enc, &out, &decryption, None).unwrap();
        verify_decrypted(&out, &enc, &decryption).unwrap();
        fs::remove_file(&enc).unwrap();
        if out.is_dir() {
            fs::remove_dir_all(&out).unwrap();
        } else {
            fs::remove_file(&out).unwrap();
        }
    }
}

// Un seul test : l'espion vaut pour tout le programme.
#[test]
fn no_file_content_remains_in_freed_memory() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir(tmp.path().join("d")).unwrap();
    let content = MARK.repeat((BLOCK + BLOCK / 2) / MARK.len());
    fs::write(tmp.path().join("d/a"), &content).unwrap();

    for flags in [Flags::empty(), Flags::COMPRESSED, Flags::PARANOID] {
        for wiping in [false, true] {
            WIPING.store(wiping, SeqCst);
            WATCHING.store(true, SeqCst);
            work(tmp.path(), flags);
            WATCHING.store(false, SeqCst);
            let small = SMALL_LEAKS.swap(0, SeqCst);
            let blocks = BLOCK_LEAKS.swap(0, SeqCst);
            assert_eq!(blocks, 0, "blocs non effacés : {flags:?}, {wiping}");
            // Témoin : l'espion trouve bien les tampons des autres bibliothèques.
            assert_eq!(small > 0, !wiping, "{small} fuite(s) : {flags:?}");
        }
    }
}
