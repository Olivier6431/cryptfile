//! Fichiers d'un dossier publiés sans que le système confirme leur enregistrement.

use std::path::Path;

use anyhow::Result;

use cryptfile::pipeline::output::PublicationError;
use cryptfile::util::Leftover;

use super::SHOWN_ERRORS;
use crate::widgets::name;

/// Doutes à annoncer à la fin d'un dossier traité fichier par fichier.
#[derive(Default)]
pub(super) struct Doubts {
    files: Vec<String>,
    cause: String,
}

impl Doubts {
    /// Met de côté le doute sur `file` : il est complet et son original est gardé, donc
    /// les fichiers suivants peuvent être traités. Rend toute autre erreur.
    pub(super) fn set_aside(&mut self, file: &Path, result: Result<()>) -> Result<()> {
        let Err(error) = result else { return Ok(()) };
        match error.downcast_ref() {
            Some(PublicationError::Uncertain { cause, .. }) => {
                self.cause = cause.to_string();
                self.files.push(name(file));
                Ok(())
            }
            _ => Err(error),
        }
    }

    /// Ajoute les doutes à la fin de l'opération : ce n'est plus un succès complet.
    pub(super) fn conclude(mut self, result: Result<String>) -> Result<String> {
        if self.files.is_empty() {
            return result;
        }
        let count = self.files.len();
        self.files.truncate(SHOWN_ERRORS);
        let text = format!(
            "Le système n'a pas confirmé l'enregistrement sur le disque de {count} \
             résultat(s) ({}). Ils sont complets, mais une coupure de courant pourrait \
             encore les abîmer. Les fichiers de départ sont gardés : ne les supprimez pas \
             avant d'avoir vérifié. Par exemple :\n{}",
            self.cause,
            self.files.join("\n")
        );
        Err(match result {
            Ok(done) => Leftover(format!("{done}. {text}")).into(),
            Err(error) => error.context(Leftover(text)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptfile::util::Cancelled;

    fn uncertain() -> Result<()> {
        Err(PublicationError::Uncertain {
            output: "a".into(),
            cause: std::io::Error::other("panne"),
        }
        .into())
    }

    #[test]
    fn only_uncertain_files_are_set_aside() {
        let mut doubts = Doubts::default();
        doubts.set_aside(Path::new("a"), Ok(())).unwrap();
        assert_eq!(doubts.conclude(Ok("fini".into())).unwrap(), "fini");

        let mut doubts = Doubts::default();
        assert!(
            doubts
                .set_aside(Path::new("a"), Err(Cancelled.into()))
                .is_err()
        );
        let unknown = PublicationError::Unknown {
            output: "a".into(),
            temp: "t".into(),
            cause: std::io::Error::other("panne"),
        };
        assert!(
            doubts
                .set_aside(Path::new("a"), Err(unknown.into()))
                .is_err()
        );
    }

    #[test]
    fn doubts_are_never_announced_as_a_success() {
        for result in [Ok("fini".to_owned()), Err(Cancelled.into())] {
            let mut doubts = Doubts::default();
            for i in 0..7 {
                doubts
                    .set_aside(Path::new(&format!("f{i}")), uncertain())
                    .unwrap();
            }
            let failure = super::super::Job::failure(&doubts.conclude(result).unwrap_err());
            assert!(!failure.harmless);
            assert!(failure.message.contains("7 résultat(s)"));
            assert!(failure.message.contains("f4") && !failure.message.contains("f5"));
        }
    }
}
