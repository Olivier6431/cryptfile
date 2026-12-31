//! Ce que l'on sait d'une sortie après avoir essayé de lui donner son nom définitif.
//!
//! | Résultat | État de la sortie |
//! |---|---|
//! | `Ok` | Publiée et synchronisée, selon les garanties du système |
//! | [`PublicationError::Uncertain`] | Publiée et complète, mais peut-être pas durable |
//! | [`PublicationError::Unknown`] | Impossible à déterminer : rien n'est supprimé |
//! | Toute autre erreur | Non publiée |

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::util::identity::{self, Identity};

/// Publication qui n'est ni un succès complet, ni un échec complet.
///
/// Le fichier de départ ne doit pas être supprimé.
#[derive(Debug)]
pub enum PublicationError {
    /// `output` est complet, mais le système n'a pas confirmé son enregistrement.
    Uncertain {
        /// Sortie publiée.
        output: PathBuf,
        /// Réponse du système.
        cause: io::Error,
    },
    /// Impossible de savoir si `output` a été créé.
    Unknown {
        /// Sortie demandée.
        output: PathBuf,
        /// Nom temporaire, qui existe peut-être encore.
        temp: PathBuf,
        /// Vrai si le contenu est en clair.
        clear: bool,
        /// Réponse du système.
        cause: io::Error,
    },
}

impl fmt::Display for PublicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uncertain { output, cause } => write!(
                f,
                "« {} » est complet, mais le système n'a pas confirmé son enregistrement \
                 sur le disque ({cause}). Une coupure de courant pourrait encore l'abîmer. \
                 Le fichier de départ est gardé : ne le supprimez pas avant d'avoir \
                 vérifié ce résultat",
                output.display()
            ),
            Self::Unknown {
                output,
                temp,
                clear,
                cause,
            } => write!(
                f,
                "Impossible de savoir si « {} » a été créé ({cause}). Rien n'a été supprimé, \
                 et le fichier de départ est gardé. Vérifiez cet élément. S'il manque, son \
                 contenu{} est peut-être ici : {}",
                output.display(),
                if *clear { ", en clair," } else { "" },
                temp.display()
            ),
        }
    }
}

impl std::error::Error for PublicationError {}

/// État réel après une erreur de publication.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Fate {
    Published,
    NotPublished,
    Unknown,
}

/// Cherche où se trouve vraiment l'élément `identity`, sans se fier à l'erreur reçue.
///
/// `temp` est `None` pour un fichier qui n'a jamais eu de nom.
pub(super) fn fate(identity: Identity, temp: Option<&Path>, output: &Path) -> Fate {
    let is_there = |path: &Path| -> io::Result<bool> {
        #[cfg(test)]
        crate::util::faults::check(crate::util::faults::Point::Inspect, path)?;
        match identity::of_path(path) {
            Ok(facts) => Ok(facts.identity == identity),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    };
    match (is_there(output), temp.map_or(Ok(true), is_there)) {
        (Ok(true), _) => Fate::Published,
        (Ok(false), Ok(true)) => Fate::NotPublished,
        // Illisible, ou disparu des deux endroits.
        _ => Fate::Unknown,
    }
}
