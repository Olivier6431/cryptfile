//! Publication d'un fichier : son nom définitif, puis la durabilité de ce nom.

use std::path::Path;
use std::{fs, io};

use anyhow::{Context, Result};

use super::{Contents, PendingOutput, patiently, temporary_path, vanishing};
use crate::pipeline::output::already_exists;
use crate::pipeline::output::durable::sync_parent;
use crate::pipeline::output::publication::{Fate, PublicationError, fate};
use crate::util::Leftover;
#[cfg(test)]
use crate::util::faults::{self, Point};

impl PendingOutput {
    /// Donne au fichier son nom définitif. Son contenu doit déjà être synchronisé.
    ///
    /// Le nom définitif n'apparaît qu'avec le contenu complet, sauf sur un système de
    /// fichiers sans liens physiques (FAT) : il est alors réservé juste avant.
    ///
    /// # Errors
    ///
    /// [`PublicationError`] si le fichier est publié sans certitude. Après toute autre
    /// erreur, il ne l'est pas, sauf avec [`Leftover`] : seul son nom temporaire reste.
    pub(in crate::pipeline) fn persist(mut self, output: &Path, overwrite: bool) -> Result<()> {
        let context = || format!("Création de : {}", output.display());
        let doubt = if !self.vanishing {
            if cfg!(windows) {
                self.file = None; // Windows ne renomme pas toujours un fichier ouvert.
            }
            if overwrite {
                let renamed = attempt(output, || fs::rename(&self.temp, output));
                self.settle(renamed, output)?
            } else {
                let linked = attempt(output, || fs::hard_link(&self.temp, output));
                self.publish_closed(output, linked)?
            }
        } else if overwrite {
            // Un lien ne remplace rien : il passe par un second nom temporaire.
            let named = temporary_path(output);
            vanishing::publish(self.file()?, &self.temp, &named).with_context(context)?;
            let renamed = attempt(output, || fs::rename(&named, output));
            let doubt = self.settle(renamed, output);
            if !self.settled {
                let _ = fs::remove_file(&named);
            }
            doubt?
        } else {
            // Contrairement à un renommage, échoue si le nom est déjà pris.
            let linked = attempt(output, || {
                vanishing::publish(self.file().map_err(io::Error::other)?, &self.temp, output)
            });
            self.settle(linked, output)?
        };
        let doubt = self.doubt.take().or(doubt);
        self.confirm(output, doubt)
    }

    /// Conclut une tentative de publication, d'après l'état réel du disque.
    ///
    /// Retourne l'erreur reçue si le fichier est publié malgré elle.
    fn settle(&mut self, result: io::Result<()>, output: &Path) -> Result<Option<io::Error>> {
        let Err(cause) = result else {
            self.settled = true;
            return Ok(None);
        };
        // Sous Linux, un fichier effacé par le système n'a pas de nom temporaire.
        let named = !(self.vanishing && cfg!(unix));
        match fate(self.identity, named.then_some(&self.temp), output) {
            Fate::Published => {
                self.settled = true;
                Ok(Some(cause))
            }
            Fate::NotPublished if cause.kind() == io::ErrorKind::AlreadyExists => {
                Err(already_exists(output))
            }
            Fate::NotPublished => {
                Err(cause).with_context(|| format!("Création de : {}", output.display()))
            }
            Fate::Unknown => {
                self.settled = true;
                Err(PublicationError::Unknown {
                    output: output.to_path_buf(),
                    temp: self.temp.clone(),
                    clear: self.contents == Contents::Clear,
                    cause,
                }
                .into())
            }
        }
    }

    /// Suite de [`Self::persist`] pour un fichier ordinaire. `linked` est le résultat du
    /// lien physique, qui échoue si le nom est déjà pris.
    pub(super) fn publish_closed(
        &mut self,
        output: &Path,
        linked: io::Result<()>,
    ) -> Result<Option<io::Error>> {
        let refused = matches!(&linked, Err(e) if e.kind() != io::ErrorKind::AlreadyExists);
        match self.settle(linked, output) {
            // Sans liens physiques, le nom est réservé, puis remplacé.
            Err(_) if refused && !self.settled => self.rename_to_reserved(output),
            Err(e) => Err(e),
            Ok(doubt) => {
                patiently(|| fs::remove_file(&self.temp)).map_err(|e| {
                    Leftover(format!(
                        "« {} » est complet, mais son nom temporaire, qui donne accès \
                         au même contenu, n'a pas pu être retiré ({e}) : {}",
                        output.display(),
                        self.temp.display()
                    ))
                })?;
                Ok(doubt)
            }
        }
    }

    /// Réserve le nom de façon atomique : un fichier apparu pendant le traitement
    /// n'est jamais écrasé.
    fn rename_to_reserved(&mut self, output: &Path) -> Result<Option<io::Error>> {
        fs::File::create_new(output).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => already_exists(output),
            _ => anyhow::Error::new(e).context(format!("Création de : {}", output.display())),
        })?;
        let renamed = attempt(output, || fs::rename(&self.temp, output));
        let doubt = self.settle(renamed, output);
        if !self.settled {
            let _ = fs::remove_file(output); // Notre réservation, vide.
        }
        doubt
    }

    /// Enregistre le nom définitif. Le fichier est déjà publié : il n'est plus supprimé.
    fn confirm(&self, output: &Path, doubt: Option<io::Error>) -> Result<()> {
        let confirmed = doubt.map_or(Ok(()), Err).and_then(|()| {
            if let Some(file) = &self.file {
                // Privé jusqu'ici, même si la publication échoue.
                #[cfg(unix)]
                file.set_permissions(self.permissions.clone())?;
                file.sync_all()?; // Les droits et le nombre de noms ont changé.
            }
            sync_parent(output)
        });
        confirmed.map_err(|cause| {
            let output = output.to_path_buf();
            PublicationError::Uncertain { output, cause }.into()
        })
    }
}

/// Essaie de publier, avec patience sous Windows.
pub(super) fn attempt(
    _output: &Path,
    mut action: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(test)]
    faults::check(Point::Publish, _output)?;
    patiently(&mut action)?;
    #[cfg(test)]
    faults::check(Point::PublishAnswer, _output)?;
    Ok(())
}
