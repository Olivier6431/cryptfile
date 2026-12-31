//! Suppression de fichiers vérifiés, et d'eux seuls.

use std::fmt;
use std::path::{Component, Path, PathBuf, Prefix};

use anyhow::{Context, Result};

use super::compare::Contents;
use crate::util::locked_file::LockedFile;
use crate::util::secure_delete::remove_empty_dir;

/// Vrai si ce système permet de supprimer automatiquement un fichier vérifié.
///
/// Il faut empêcher les autres programmes d'écrire entre la vérification et la
/// suppression. Seul Windows a un verrou obligatoire : ailleurs, un document
/// enregistré au mauvais moment serait détruit.
pub const CAN_DELETE_VERIFIED: bool = cfg!(windows);

/// Refuse une suppression automatique qui ne serait pas sûre pour `path`.
///
/// À appeler avant de commencer, pour ne pas échouer à la fin.
///
/// # Errors
///
/// Échoue si le système n'a pas de verrou obligatoire, si `path` est sur un disque
/// réseau ou s'il est inaccessible.
pub fn ensure_can_delete(path: &Path) -> Result<()> {
    anyhow::ensure!(
        CAN_DELETE_VERIFIED,
        "La suppression automatique n'existe que sous Windows : ailleurs, un fichier \
         modifié au dernier moment pourrait être perdu"
    );
    let real = std::fs::canonicalize(path)
        .with_context(|| format!("Impossible d'accéder à : {}", path.display()))?;
    anyhow::ensure!(
        !is_remote(&real),
        "La suppression automatique est refusée sur un disque réseau, où un autre \
         ordinateur peut modifier les fichiers : {}",
        path.display()
    );
    Ok(())
}

/// Vrai si `real`, un chemin rendu par `canonicalize`, est sur le réseau.
fn is_remote(real: &Path) -> bool {
    matches!(
        real.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..))
    )
}

/// Un contenu en clair et son fichier chiffré, comparés et toujours ouverts.
///
/// Sous Windows, aucun des deux ne peut changer tant que cette valeur existe.
#[derive(Debug)]
pub struct Verified {
    plain: PathBuf,
    contents: Contents,
    encrypted: LockedFile,
}

impl Verified {
    pub(super) fn new(plain: &Path, contents: Contents, encrypted: LockedFile) -> Self {
        Self {
            plain: plain.to_path_buf(),
            contents,
            encrypted,
        }
    }

    /// Supprime l'original : les fichiers comparés, puis les dossiers vides.
    ///
    /// Un élément ajouté depuis la vérification est gardé, avec son dossier.
    ///
    /// # Errors
    ///
    /// Échoue sans rien supprimer si le fichier chiffré ou un original n'est plus en
    /// place, ou si la suppression n'est pas sûre ici ([`ensure_can_delete`]).
    /// Échoue avec [`PartialDeletion`] si la suppression s'arrête en chemin ou s'il
    /// reste des éléments à la fin.
    pub fn delete_source(self) -> Result<()> {
        ensure_can_delete(&self.plain)?;
        self.encrypted.sync()?;
        self.ensure_in_place()?;
        self.destroy_source(|_| {})
    }

    /// `before_each` est appelé avant chaque destruction, pour les tests.
    pub(super) fn destroy_source(self, before_each: impl Fn(usize)) -> Result<()> {
        let Self {
            plain,
            contents,
            encrypted,
        } = self;
        let is_dir = std::fs::symlink_metadata(&plain)
            .with_context(|| format!("Accès à : {}", plain.display()))?
            .is_dir();

        let mut report = PartialDeletion::default();
        let mut files = contents.files.into_iter();
        while let Some(file) = files.next() {
            before_each(report.deleted.len());
            let path = file.path().to_path_buf();
            // Contrôles d'abord : leur échec laisse ce fichier intact.
            let checked = encrypted
                .ensure_in_place()
                .and_then(|()| file.ensure_in_place());
            let result = match checked {
                Ok(()) => file.destroy(None).inspect_err(|_| {
                    report.damaged = Some(path.clone());
                }),
                Err(e) => Err(e),
            };
            if let Err(cause) = result {
                if report.damaged.is_none() {
                    report.kept.push(path);
                }
                report.kept.extend(files.map(|f| f.path().to_path_buf()));
                // Un fichier disparu entre-temps n'est ni gardé, ni supprimé par nous.
                report.kept.retain(|p| p.symlink_metadata().is_ok());
                return Err(cause.context(report));
            }
            report.deleted.push(path);
        }
        if !is_dir {
            return Ok(());
        }

        // Du plus profond au moins profond.
        let mut dirs = contents.dirs;
        dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
        dirs.push(plain);
        let mut cause = None;
        // Un dossier occupé n'empêche pas de retirer les autres.
        for dir in dirs {
            if let Err(e) = remove_dir(&dir) {
                cause.get_or_insert(e);
                report.kept.push(dir);
            }
        }
        cause.map_or(Ok(()), |cause| Err(cause.context(report)))
    }

    /// Supprime le fichier chiffré.
    ///
    /// # Errors
    ///
    /// Échoue sans rien supprimer si un fichier déchiffré n'est plus en place ou ne
    /// peut pas être synchronisé, ou si la suppression n'est pas sûre ici
    /// ([`ensure_can_delete`]).
    pub fn delete_encrypted(self) -> Result<()> {
        ensure_can_delete(self.encrypted.path())?;
        for file in &self.contents.files {
            file.sync()?;
        }
        self.ensure_in_place()?;
        self.encrypted.destroy(None)
    }

    fn ensure_in_place(&self) -> Result<()> {
        self.encrypted.ensure_in_place()?;
        self.contents
            .files
            .iter()
            .try_for_each(LockedFile::ensure_in_place)
    }
}

/// Bilan d'une suppression qui n'est pas allée au bout.
#[derive(Debug, Default)]
pub struct PartialDeletion {
    /// Fichiers supprimés. Le fichier chiffré les contient.
    pub deleted: Vec<PathBuf>,
    /// Fichiers intacts, ou dossiers qui ne sont pas vides.
    pub kept: Vec<PathBuf>,
    /// Fichier dont l'écrasement a commencé. Le fichier chiffré le contient.
    pub damaged: Option<PathBuf>,
}

impl fmt::Display for PartialDeletion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// Nombre d'éléments nommés dans chaque liste.
        const SHOWN: usize = 20;
        write!(f, "Suppression incomplète.")?;
        for (title, paths) in [
            ("Supprimés", self.deleted.as_slice()),
            ("Gardés", self.kept.as_slice()),
            ("Peut-être abîmé", self.damaged.as_slice()),
        ] {
            if paths.is_empty() {
                continue;
            }
            write!(f, "\n{title} ({}) :", paths.len())?;
            for path in paths.iter().take(SHOWN) {
                write!(f, "\n- {}", path.display())?;
            }
            if let Some(others @ 1..) = paths.len().checked_sub(SHOWN) {
                write!(f, "\n- et {others} autres")?;
            }
        }
        write!(f, "\nCause")
    }
}

/// Supprime un dossier vérifié s'il est vide, sans suivre un lien.
fn remove_dir(dir: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(dir)
        .with_context(|| format!("Dossier disparu : {}", dir.display()))?;
    anyhow::ensure!(
        metadata.is_dir(),
        "Un lien a remplacé ce dossier, et a été gardé : {}",
        dir.display()
    );
    remove_empty_dir(dir).with_context(|| {
        format!(
            "Dossier gardé, car il contient des éléments ajoutés depuis la vérification \
             ou il est utilisé : {}",
            dir.display()
        )
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn network_drives_are_recognised() {
        for (path, remote) in [
            (r"\\?\UNC\serveur\partage\a", true),
            (r"\\serveur\partage\a", true),
            (r"\\?\C:\a", false),
            (r"C:\a", false),
        ] {
            assert_eq!(is_remote(Path::new(path)), remote, "{path}");
        }
        let tmp = tempfile::TempDir::new().unwrap();
        ensure_can_delete(tmp.path()).unwrap();
        assert!(ensure_can_delete(&tmp.path().join("absent")).is_err());
    }
}
