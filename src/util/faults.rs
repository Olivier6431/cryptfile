//! Pannes simulées et journal des synchronisations, pour les tests seulement.

use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

/// Moment où une panne peut être provoquée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    /// Synchronisation d'un fichier.
    File,
    /// Synchronisation d'un dossier avant la publication.
    Folder,
    /// Synchronisation du dossier parent, après la publication.
    Parent,
    /// Publication refusée : rien n'a changé.
    Publish,
    /// Publication faite, mais le système répond par une erreur.
    PublishAnswer,
    /// Lecture de l'état après une publication en erreur.
    Inspect,
}

thread_local! {
    static ARMED: RefCell<Vec<(Point, usize, io::ErrorKind)>> = const { RefCell::new(Vec::new()) };
    static LOG: RefCell<Vec<(Point, PathBuf)>> = const { RefCell::new(Vec::new()) };
}

/// Désarme les pannes à la libération.
pub(crate) struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.take();
    }
}

/// Fait échouer chaque point au passage indiqué, compté à partir de 0.
pub(crate) fn arm(faults: &[(Point, usize, io::ErrorKind)]) -> Armed {
    ARMED.set(faults.to_vec());
    LOG.take();
    Armed
}

/// Points franchis avec succès depuis le dernier appel à [`arm`].
pub(crate) fn log() -> Vec<(Point, PathBuf)> {
    LOG.with_borrow(Clone::clone)
}

/// Note le passage à `point`, ou échoue si une panne y est prévue.
pub(crate) fn check(point: Point, path: &Path) -> io::Result<()> {
    let kind = ARMED.with_borrow_mut(|faults| {
        let i = faults.iter().position(|(p, ..)| *p == point)?;
        if faults[i].1 == 0 {
            return Some(faults.remove(i).2);
        }
        faults[i].1 -= 1;
        None
    });
    if let Some(kind) = kind {
        return Err(io::Error::new(kind, "panne simulée"));
    }
    LOG.with_borrow_mut(|log| log.push((point, path.to_path_buf())));
    Ok(())
}
