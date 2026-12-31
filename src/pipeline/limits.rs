//! Limites d'écriture pendant un déchiffrement.
//!
//! Un petit fichier compressé peut produire un contenu énorme. L'écriture s'arrête
//! avant de remplir le disque : un système sans espace libre devient instable, et
//! les autres programmes peuvent alors perdre des données.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::util::{Cancel, to_u64};

/// Limites d'écriture d'un déchiffrement.
#[derive(Debug, Clone, Default)]
pub struct RestoreLimits {
    /// Taille maximale de la sortie, en octets. `None` : aucune.
    pub max_bytes: Option<u64>,
    /// Espace à laisser libre sur le disque, en octets. `None` : 1 % du disque, sans
    /// dépasser 64 Mio, pour qu'un petit fichier s'ouvre sur un disque presque plein.
    pub min_free: Option<u64>,
}

/// Réserve maximale laissée libre par défaut.
const MAX_RESERVE: u64 = 64 * 1024 * 1024;

/// Quantité écrite entre deux contrôles de l'espace libre et de l'annulation.
const CHECK_EVERY: u64 = 4 * 1024 * 1024;

/// Place comptée pour chaque élément d'un dossier, même vide.
const ENTRY_COST: u64 = 4096;

/// L'écriture dépasserait une limite. Rien n'est perdu : la source est gardée.
#[derive(Debug, PartialEq, Eq)]
pub enum OverLimit {
    /// Le disque n'a pas assez d'espace libre.
    LowSpace {
        /// Espace libre, en octets.
        free: u64,
        /// Espace nécessaire, réserve comprise, en octets.
        needed: u64,
    },
    /// La sortie dépasse la taille maximale demandée, en octets.
    TooLarge(u64),
}

impl fmt::Display for OverLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mib = |bytes: &u64| bytes.div_ceil(1024 * 1024);
        match self {
            Self::LowSpace { free, needed } => write!(
                f,
                "Espace disque insuffisant : {} Mio libres, il en faut au moins {}, \
                 réserve comprise. Le fichier chiffré est gardé",
                free / (1024 * 1024),
                mib(needed)
            ),
            Self::TooLarge(max) => write!(
                f,
                "Le contenu dépasse la limite de {} Mio. Le fichier chiffré est gardé",
                mib(max)
            ),
        }
    }
}

impl std::error::Error for OverLimit {}

/// Suit ce qu'une opération écrit dans un dossier.
pub(super) struct Budget<'a> {
    folder: PathBuf,
    limits: &'a RestoreLimits,
    cancel: &'a Cancel,
    written: u64,
    /// Octets annoncés depuis la dernière lecture de l'espace libre.
    unchecked: u64,
}

impl<'a> Budget<'a> {
    pub(super) fn new(output: &Path, limits: &'a RestoreLimits, cancel: &'a Cancel) -> Self {
        let parent = output.parent().filter(|p| !p.as_os_str().is_empty());
        Self {
            folder: parent.unwrap_or(Path::new(".")).to_path_buf(),
            limits,
            cancel,
            written: 0,
            unchecked: 0,
        }
    }

    pub(super) fn cancel(&self) -> &'a Cancel {
        self.cancel
    }

    /// Vérifie que `len` octets de plus tiennent sur le disque, sans les compter.
    pub(super) fn ensure_room(&self, len: u64) -> Result<(), OverLimit> {
        if let Some(max) = self.limits.max_bytes
            && self.written.saturating_add(len) > max
        {
            return Err(OverLimit::TooLarge(max));
        }
        // Espace illisible sur certains systèmes de fichiers : un disque plein donne
        // alors une erreur d'écriture ordinaire, avec le même nettoyage.
        let stats = match fs4::statvfs(&self.folder) {
            Ok(stats) if stats.total_space() > 0 => stats,
            _ => return Ok(()),
        };
        let reserve = self
            .limits
            .min_free
            .unwrap_or_else(|| (stats.total_space() / 100).min(MAX_RESERVE));
        let needed = reserve.saturating_add(len);
        let free = stats.available_space();
        if free < needed {
            return Err(OverLimit::LowSpace { free, needed });
        }
        Ok(())
    }

    /// Annonce l'écriture de `len` octets. À appeler avant d'écrire.
    pub(super) fn spend(&mut self, len: u64) -> io::Result<()> {
        let unchecked = self.unchecked.saturating_add(len);
        let too_large = |max| self.written.saturating_add(len) > max;
        if self.written == 0
            || unchecked >= CHECK_EVERY
            || self.limits.max_bytes.is_some_and(too_large)
        {
            self.cancel.check().map_err(io::Error::other)?;
            self.ensure_room(len).map_err(io::Error::other)?;
            self.unchecked = 0;
        } else {
            self.unchecked = unchecked;
        }
        self.written = self.written.saturating_add(len);
        Ok(())
    }

    /// Annonce un élément de dossier, dont le contenu fait `size` octets.
    pub(super) fn spend_entry(&mut self, size: u64) -> io::Result<()> {
        self.spend(size.saturating_add(ENTRY_COST))
    }
}

/// Writer qui respecte un [`Budget`].
pub(super) struct Limited<'a, W> {
    pub(super) inner: W,
    pub(super) budget: Budget<'a>,
}

impl<W: Write> Write for Limited<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.budget.spend(to_u64(buf.len()))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(result: io::Result<()>) -> OverLimit {
        result.unwrap_err().downcast().unwrap()
    }

    #[test]
    fn size_limit_counts_everything_written() {
        let (limits, cancel) = (
            RestoreLimits {
                max_bytes: Some(10),
                min_free: Some(0),
            },
            Cancel::default(),
        );
        let mut budget = Budget::new(Path::new("a"), &limits, &cancel);
        budget.spend(6).unwrap();
        budget.spend(4).unwrap();
        assert_eq!(refusal(budget.spend(1)), OverLimit::TooLarge(10));
        // Sans débordement d'entier.
        assert_eq!(refusal(budget.spend(u64::MAX)), OverLimit::TooLarge(10));
    }

    #[test]
    fn free_space_is_checked_at_the_start_then_regularly() {
        let cancel = Cancel::default();
        let huge = RestoreLimits {
            min_free: Some(u64::MAX),
            ..Default::default()
        };
        let mut budget = Budget::new(Path::new("a"), &huge, &cancel);
        let low = |e| matches!(e, OverLimit::LowSpace { .. });
        assert!(low(refusal(budget.spend(1))));

        let none = RestoreLimits {
            min_free: Some(0),
            ..Default::default()
        };
        let mut budget = Budget::new(Path::new("a"), &none, &cancel);
        budget.spend(1).unwrap();
        // Une grande annonce est contrôlée tout de suite.
        assert!(low(refusal(budget.spend(u64::MAX / 2))));

        // De petites écritures le sont après `CHECK_EVERY` octets.
        budget.limits = &huge;
        for _ in 0..3 {
            budget.spend(1024 * 1024).unwrap();
        }
        assert!(low(refusal(budget.spend(1024 * 1024))));
    }

    #[test]
    fn cancellation_stops_the_writing() {
        let (limits, cancel) = (RestoreLimits::default(), Cancel::default());
        let mut writer = Limited {
            inner: Vec::new(),
            budget: Budget::new(Path::new("a"), &limits, &cancel),
        };
        writer.write_all(b"ab").unwrap();
        cancel.request();
        // Contrôlé à intervalles réguliers, pas à chaque octet.
        writer.write_all(b"c").unwrap();
        assert!(writer.write_all(&[0; 4 << 20]).is_err());
        assert_eq!(writer.inner, b"abc");
    }

    #[test]
    fn messages_are_understandable() {
        let low = OverLimit::LowSpace {
            free: 3 * 1024 * 1024,
            needed: 5 * 1024 * 1024 + 1,
        };
        assert!(
            low.to_string()
                .contains("3 Mio libres, il en faut au moins 6")
        );
        assert!(OverLimit::TooLarge(1).to_string().contains("1 Mio"));
    }
}
