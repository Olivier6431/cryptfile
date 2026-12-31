//! Annulation d'une opération longue, demandée depuis un autre thread.
//!
//! L'opération s'arrête au prochain contrôle, par une erreur ordinaire : le
//! nettoyage est donc le même que pour tout autre échec.

use std::fmt;
use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Signal d'annulation. Les clones partagent le même état.
#[derive(Clone, Default)]
pub struct Cancel {
    requested: Arc<AtomicBool>,
    /// Tests : nombre de contrôles réussis avant l'annulation.
    #[cfg(test)]
    countdown: Option<Arc<std::sync::atomic::AtomicUsize>>,
    /// Tests : appelé à chaque contrôle, pour agir à un moment précis.
    #[cfg(test)]
    probe: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Cancel {
    /// Demande l'arrêt de l'opération.
    pub fn request(&self) {
        self.requested.store(true, Ordering::Relaxed);
    }

    /// Vrai si l'arrêt a été demandé.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::Relaxed)
    }

    /// Échoue avec [`Cancelled`] si l'arrêt a été demandé.
    ///
    /// # Errors
    ///
    /// Retourne [`Cancelled`] si l'arrêt a été demandé.
    pub fn check(&self) -> Result<(), Cancelled> {
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            probe();
        }
        #[cfg(test)]
        if let Some(countdown) = &self.countdown {
            let left = countdown.load(Ordering::Relaxed);
            if left == 0 {
                self.request();
            }
            countdown.store(left.saturating_sub(1), Ordering::Relaxed);
        }
        if self.is_requested() {
            return Err(Cancelled);
        }
        Ok(())
    }

    /// Lecteur qui échoue dès que l'arrêt est demandé.
    pub(crate) fn reader<R: Read>(&self, inner: R) -> CancelReader<'_, R> {
        CancelReader {
            inner,
            cancel: self,
        }
    }

    /// Signal qui se déclenche au contrôle qui suit `checks` contrôles réussis.
    #[cfg(test)]
    pub(crate) fn after(checks: usize) -> Self {
        Self {
            countdown: Some(Arc::new(checks.into())),
            ..Self::default()
        }
    }

    /// Signal qui n'annule rien, mais appelle `probe` à chaque contrôle.
    #[cfg(test)]
    pub(crate) fn probing(probe: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            probe: Some(Arc::new(probe)),
            ..Self::default()
        }
    }
}

/// Erreur d'une opération annulée.
#[derive(Debug)]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Opération annulée")
    }
}

impl std::error::Error for Cancelled {}

/// Vrai si `error` vient d'une annulation, et non d'un autre échec.
///
/// Compare les textes : `io::Error` et tar cachent le type de l'erreur d'origine.
#[must_use]
pub fn is_cancelled(error: &anyhow::Error) -> bool {
    let expected = Cancelled.to_string();
    error.chain().any(|cause| cause.to_string() == expected)
}

pub(crate) struct CancelReader<'a, R> {
    inner: R,
    cancel: &'a Cancel,
}

impl<R: Read> Read for CancelReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.cancel.check().map_err(io::Error::other)?;
        self.inner.read(buf)
    }
}

/// Message à montrer même si l'opération a été annulée : il reste quelque chose
/// sur le disque.
#[derive(Debug)]
pub struct Leftover(pub String);

impl fmt::Display for Leftover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Leftover {}
