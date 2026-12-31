//! Coût maximal d'Argon2id accepté sans accord de l'utilisateur.
//!
//! Les réglages viennent de l'en-tête, qui n'est pas encore authentifié : un
//! fichier piégé peut demander jusqu'aux bornes de [`KdfParams::validate`]. Les
//! fichiers créés par l'interface ne dépassent jamais le mode paranoïaque. Seule
//! l'ancienne ligne de commande permettait plus : ces fichiers restent lisibles,
//! mais seulement sur demande.

use std::fmt;

use anyhow::Result;

use crate::crypto::kdf::KdfParams;

/// Vrai si ces réglages ne sont pas plus coûteux que le mode paranoïaque, en mémoire
/// et en calcul (mémoire × passes).
#[must_use]
pub fn is_usual(params: &KdfParams) -> bool {
    let max = KdfParams::paranoid();
    let work = |p: &KdfParams| u64::from(p.memory_kib).saturating_mul(p.iterations.into());
    params.memory_kib <= max.memory_kib && work(params) <= work(&max)
}

/// Un fichier précis, refusé pour son coût.
///
/// Le sel, tiré au hasard à chaque chiffrement, distingue ce fichier d'un autre
/// placé au même endroit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeavyFile {
    /// Réglages Argon2id demandés par l'en-tête.
    pub kdf: KdfParams,
    /// Sel Argon2id de l'en-tête.
    pub salt: [u8; 32],
}

impl HeavyFile {
    /// `None` si ces réglages n'ont besoin d'aucun accord.
    #[must_use]
    pub fn unless_usual(kdf: &KdfParams, salt: &[u8; 32]) -> Option<Self> {
        (!is_usual(kdf)).then(|| Self {
            kdf: kdf.clone(),
            salt: *salt,
        })
    }

    /// Mémoire demandée, en Mio.
    #[must_use]
    pub fn memory_mib(&self) -> u32 {
        self.kdf.memory_kib.div_ceil(1024)
    }
}

impl fmt::Display for HeavyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ce fichier demande {} Mio de mémoire et {} passe(s) de calcul, plus que \
             cryptfile n'en utilise. Il est peut-être piégé",
            self.memory_mib(),
            self.kdf.iterations
        )
    }
}

impl std::error::Error for HeavyFile {}

/// Réglages Argon2id acceptés pour ouvrir un fichier.
///
/// Les bornes absolues de [`KdfParams::validate`] s'appliquent dans tous les cas.
#[derive(Debug, Clone, Default)]
pub enum CostPolicy {
    /// Lecture d'un fichier existant : au plus le coût du mode paranoïaque.
    #[default]
    Usual,
    /// L'utilisateur a accepté ce fichier précis, à ce coût précis.
    Accepted(HeavyFile),
    /// Vérification d'un fichier qui vient d'être créé : ces réglages, et aucun autre.
    Exactly(KdfParams),
}

impl CostPolicy {
    /// Contrôle les réglages lus dans un en-tête, avant tout calcul.
    ///
    /// # Errors
    ///
    /// Échoue avec [`HeavyFile`] si un accord est nécessaire, ou si les réglages ne
    /// sont pas ceux attendus.
    pub fn check(&self, kdf: &KdfParams, salt: &[u8; 32]) -> Result<()> {
        if let Self::Exactly(expected) = self {
            anyhow::ensure!(
                kdf == expected,
                "Les réglages Argon2id du fichier ne sont pas ceux choisis"
            );
            return Ok(());
        }
        let refused = HeavyFile::unless_usual(kdf, salt);
        match (self, refused) {
            (_, None) => Ok(()),
            (Self::Accepted(accepted), Some(file)) if *accepted == file => Ok(()),
            (_, Some(file)) => Err(file.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::{MAX_ITERATIONS, MAX_MEMORY_KIB};

    fn params(memory_kib: u32, iterations: u32) -> KdfParams {
        KdfParams {
            memory_kib,
            iterations,
            parallelism: 1,
        }
    }

    #[test]
    fn program_settings_are_usual() {
        assert!(is_usual(&KdfParams::standard()));
        assert!(is_usual(&KdfParams::paranoid()));
        assert!(is_usual(&params(64, MAX_ITERATIONS)));
    }

    #[test]
    fn more_memory_or_more_work_is_refused() {
        let max = KdfParams::paranoid();
        for heavy in [
            params(max.memory_kib + 1, 1),
            params(max.memory_kib, max.iterations + 1),
            params(max.memory_kib / 4, MAX_ITERATIONS),
            params(MAX_MEMORY_KIB, MAX_ITERATIONS),
            params(u32::MAX, u32::MAX),
        ] {
            assert!(!is_usual(&heavy), "{heavy:?}");
        }
    }

    #[test]
    fn consent_covers_one_file_at_one_cost() {
        let heavy = params(MAX_MEMORY_KIB, 1);
        let file = HeavyFile {
            kdf: heavy.clone(),
            salt: [1; 32],
        };
        let refused = CostPolicy::Usual.check(&heavy, &[1; 32]).unwrap_err();
        assert_eq!(refused.downcast::<HeavyFile>().unwrap(), file);

        let accepted = CostPolicy::Accepted(file);
        accepted.check(&heavy, &[1; 32]).unwrap();
        accepted.check(&KdfParams::standard(), &[9; 32]).unwrap();
        // Un autre fichier, plus de passes, ou même moins cher mais différent.
        assert!(accepted.check(&heavy, &[2; 32]).is_err());
        assert!(
            accepted
                .check(&params(MAX_MEMORY_KIB, 2), &[1; 32])
                .is_err()
        );
        assert!(
            accepted
                .check(&params(MAX_MEMORY_KIB - 8, 1), &[1; 32])
                .is_err()
        );
    }

    #[test]
    fn verification_accepts_only_the_chosen_settings() {
        for chosen in [KdfParams::standard(), KdfParams::paranoid()] {
            let policy = CostPolicy::Exactly(chosen.clone());
            policy.check(&chosen, &[0; 32]).unwrap();
            // Plus fort comme plus faible.
            for iterations in [chosen.iterations - 1, chosen.iterations + 1] {
                let other = KdfParams {
                    iterations,
                    ..chosen.clone()
                };
                assert!(policy.check(&other, &[0; 32]).is_err());
            }
        }
    }

    #[test]
    fn message_gives_the_cost() {
        let error = HeavyFile::unless_usual(&params(MAX_MEMORY_KIB, 64), &[0; 32]).unwrap();
        assert!(
            error
                .to_string()
                .contains("4096 Mio de mémoire et 64 passe")
        );
    }
}
