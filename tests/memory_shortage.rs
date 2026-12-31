//! Un manque de mémoire donne une erreur, sans plantage ni fichier laissé.
//!
//! Un allocateur refuse les grands blocs, comme un système à court de mémoire.
//! Sous Linux, le vrai système peut accepter puis tuer le programme : ce cas ne
//! peut pas être rattrapé.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use cryptfile::crypto::cost::HeavyFile;
use cryptfile::crypto::kdf::{KdfParams, MAX_MEMORY_KIB, MemoryShortage};
use cryptfile::format::header::Header;
use cryptfile::pipeline::{DecryptConfig, EncryptConfig, decrypt, encrypt};
use tempfile::TempDir;
use zeroize::Zeroizing;

/// Laisse passer les blocs de 1 Mio, mais pas la mémoire d'Argon2id.
const SHORTAGE: usize = 16 * 1024 * 1024;

/// Assez pour l'ancien déni plausible (256 Mio), mais pas pour l'actuel (1 Gio).
const ONLY_LEGACY: usize = 512 * 1024 * 1024;

static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);
static REFUSED: AtomicUsize = AtomicUsize::new(0);

struct Limited;

// SAFETY : tout est délégué à `System`. Un pointeur nul signale un refus, comme
// le prévoit `GlobalAlloc`.
unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > LIMIT.load(SeqCst) {
            REFUSED.fetch_add(1, SeqCst);
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Limited = Limited;

fn open(input: &Path, output: &Path) -> anyhow::Result<usize> {
    let config = DecryptConfig {
        password: Zeroizing::new(b"motdepasse".to_vec()),
        ..Default::default()
    };
    decrypt(input, output, &config, None)
}

// Un seul test : la limite vaut pour tout le programme.
#[test]
fn shortage_is_an_error_and_heavy_files_are_refused_before_allocating() {
    let tmp = TempDir::new().unwrap();
    let path = |name: &str| tmp.path().join(name);
    let config = |deniable| EncryptConfig {
        password: Zeroizing::new(b"motdepasse".to_vec()),
        kdf_params: KdfParams {
            memory_kib: 64 * 1024,
            iterations: 1,
            parallelism: 1,
        },
        deniable,
        ..Default::default()
    };
    fs::write(path("clair"), b"secret").unwrap();
    encrypt(&path("clair"), &path("normal"), &config(false), None).unwrap();
    encrypt(&path("clair"), &path("cache"), &config(true), None).unwrap();

    let bytes = fs::read(path("normal")).unwrap();
    let mut header = Header::read_from(&mut &bytes[..]).unwrap();
    let body = header.encoded_size();
    header.argon2_mem_kib = MAX_MEMORY_KIB;
    let mut forged = header.to_bytes_encoded().unwrap();
    forged.extend_from_slice(&bytes[body..]);
    fs::write(path("piege"), forged).unwrap();
    let files = fs::read_dir(tmp.path()).unwrap().count();

    LIMIT.store(SHORTAGE, SeqCst);
    let failures = ["normal", "cache"].map(|name| open(&path(name), &path("sortie")).unwrap_err());
    let encryption = encrypt(&path("clair"), &path("sortie"), &config(false), None).unwrap_err();
    let refused = REFUSED.load(SeqCst);
    let heavy = open(&path("piege"), &path("sortie")).unwrap_err();
    let refused_after = REFUSED.load(SeqCst);
    LIMIT.store(usize::MAX, SeqCst);

    for error in failures.iter().chain([&encryption]) {
        assert!(
            format!("{error:#}").contains("Mémoire insuffisante"),
            "{error:#}"
        );
    }
    // Déni plausible : les deux formats sont essayés.
    assert_eq!(refused, 4);
    // Fichier piégé : refusé pour son coût, sans avoir demandé la mémoire.
    assert!(heavy.is::<HeavyFile>(), "{heavy:#}");
    assert_eq!(refused_after, refused);
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), files);

    // L'ancien format s'ouvre avec la mémoire qu'il demande vraiment.
    let legacy = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/deniable_v1.bin");
    LIMIT.store(ONLY_LEGACY, SeqCst);
    let opened = open(&legacy, &path("ancien"));
    let current = open(&path("cache"), &path("sortie")).unwrap_err();
    LIMIT.store(usize::MAX, SeqCst);
    opened.unwrap();
    assert_eq!(
        fs::read(path("ancien")).unwrap(),
        b"contenu de reference v2"
    );
    // Le mot de passe est bon : l'erreur ne doit pas l'accuser.
    assert!(current.is::<MemoryShortage>(), "{current:#}");
    assert!(!path("sortie").exists());

    // Le même fichier s'ouvre dès que la mémoire revient.
    open(&path("cache"), &path("retrouve")).unwrap();
    open(&path("normal"), &path("sortie")).unwrap();
    assert_eq!(fs::read(path("sortie")).unwrap(), b"secret");
}
