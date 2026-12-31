//! Aucune copie des clés ne doit rester en mémoire après un calcul.
//!
//! Un allocateur espion inspecte chaque bloc rendu au système. Sous Windows, la
//! pile est relue aussi. Les valeurs cherchées sont gardées masquées, pour que
//! le test ne trouve pas ses propres copies.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};

use cryptfile::crypto::kdf::{self, KdfParams};
use cryptfile::crypto::{cipher, keyfile};
use zeroize::Zeroize;

const MASK: u64 = 0xA5C3_9617_5B2D_E1F8;
const ARGON2_KIB: u32 = 1024;

/// Huit premiers octets de chaque secret, masqués.
static NEEDLES: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
const NAMES: [&str; 6] = [
    "mot de passe",
    "maître",
    "XChaCha20",
    "AES",
    "MAC",
    "keyfile",
];

static WATCHING: AtomicBool = AtomicBool::new(false);
static HEAP_LEAKS: AtomicUsize = AtomicUsize::new(0);
static DIRTY_ARGON2: AtomicUsize = AtomicUsize::new(0);
static ARGON2_SEEN: AtomicUsize = AtomicUsize::new(0);

struct Spy;

// SAFETY : tout est délégué à `System`. `dealloc` et `realloc` ne font que lire
// un bloc encore valide, sans allouer.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // À zéro, pour ne jamais lire d'octets non initialisés ensuite.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.load(SeqCst) {
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if bytes.len() == ARGON2_KIB as usize * 1024 {
                ARGON2_SEEN.fetch_add(1, SeqCst);
                if bytes.iter().any(|&b| b != 0) {
                    DIRTY_ARGON2.fetch_add(1, SeqCst);
                }
            } else if find(bytes).is_some() {
                HEAP_LEAKS.fetch_add(1, SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Spy = Spy;

/// Nom du premier secret présent dans `bytes`.
fn find(bytes: &[u8]) -> Option<&'static str> {
    bytes.windows(8).find_map(|w| {
        let word = u64::from_ne_bytes(w.try_into().unwrap()) ^ MASK;
        let i = NEEDLES.iter().position(|n| n.load(SeqCst) == word)?;
        Some(NAMES[i])
    })
}

fn remember(index: usize, secret: &[u8]) {
    let word = u64::from_ne_bytes(secret[..8].try_into().unwrap());
    NEEDLES[index].store(word ^ MASK, SeqCst);
}

/// Mémoire de la pile située sous l'appelant, relue par le système.
#[cfg(windows)]
#[inline(never)]
fn stack_below() -> Vec<u8> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn ReadProcessMemory(
            process: *mut c_void,
            address: *const c_void,
            buffer: *mut c_void,
            size: usize,
            read: *mut usize,
        ) -> i32;
    }
    const PAGE: usize = 4096;
    let marker = 0u8;
    let top = (&raw const marker as usize) & !(PAGE - 1);
    let mut stack = Vec::new();
    let mut page = vec![0u8; PAGE];
    for i in 0..64 {
        let mut read = 0;
        // SAFETY : le système vérifie l'adresse et écrit au plus `PAGE` octets
        // dans `page`. Une page non allouée renvoie simplement une erreur.
        let ok = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                (top - i * PAGE) as *const c_void,
                page.as_mut_ptr().cast(),
                PAGE,
                &mut read,
            )
        };
        if ok == 0 {
            break;
        }
        stack.splice(0..0, page[..read].iter().copied());
    }
    assert!(!stack.is_empty());
    stack
}

/// Vérifie la pile, hors de la fonction testée.
fn check_stack(step: &str) {
    #[cfg(windows)]
    assert_eq!(find(&stack_below()), None, "clé sur la pile après : {step}");
    #[cfg(not(windows))]
    let _ = step;
}

/// Enchaîne tous les calculs de clé. `learn` retient les secrets à chercher.
#[inline(never)]
fn run(keyfile_path: &std::path::Path, learn: bool) {
    let mut password: Vec<u8> = (0..24u8).map(|i| (i * 7 + 33) ^ 0x11).collect();
    let params = KdfParams {
        memory_kib: ARGON2_KIB,
        iterations: 1,
        parallelism: 1,
    };
    let check = |step| {
        if !learn {
            check_stack(step);
        }
    };

    let master = kdf::derive_master_key(&password, &[7; 32], &params).unwrap();
    check("Argon2id");
    let subkeys = kdf::derive_subkeys(&master, &[9; 32]).unwrap();
    check("HKDF");
    let _ = kdf::password_verification_hash(&master);
    check("vérification du mot de passe");
    let key = keyfile::hash_keyfiles_unordered(&[keyfile_path]).unwrap();
    check("keyfile");
    let _ = keyfile::keyfile_verification_hash(&master.0, &key);
    check("vérification du keyfile");

    if learn {
        remember(0, &password);
        remember(1, &master.0[..]);
        remember(2, &subkeys.chacha_key[..]);
        remember(3, &subkeys.aes_key[..]);
        remember(4, &subkeys.mac_key[..]);
        remember(5, &key.0[..]);
    }

    let (chacha, aes) = (&subkeys.chacha_key, &subkeys.aes_key);
    let ct = cipher::paranoid_encrypt(chacha, &[1; 24], aes, &[2; 12], 0, b"contenu").unwrap();
    check("chiffrement");
    cipher::paranoid_decrypt(chacha, &[1; 24], aes, &[2; 12], 0, &ct).unwrap();
    check("déchiffrement");
    password.zeroize();
}

#[test]
fn no_key_survives_in_freed_heap_or_on_the_stack() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("cle");
    std::fs::write(&path, b"keyfile jetable").unwrap();

    // Dans un autre thread : sa pile disparaît avec les secrets appris.
    std::thread::scope(|s| s.spawn(|| run(&path, true)).join().unwrap());

    WATCHING.store(true, SeqCst);
    run(&path, false);
    WATCHING.store(false, SeqCst);

    assert_eq!(ARGON2_SEEN.load(SeqCst), 1, "mémoire Argon2id non observée");
    assert_eq!(DIRTY_ARGON2.load(SeqCst), 0, "mémoire Argon2id non effacée");
    assert_eq!(HEAP_LEAKS.load(SeqCst), 0, "clé dans un bloc libéré");
}
