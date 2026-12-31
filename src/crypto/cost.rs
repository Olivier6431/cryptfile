//! Coût maximal d'Argon2id accepté sans accord de l'utilisateur.
//!
//! Les réglages viennent de l'en-tête, qui n'est pas encore authentifié : un
//! fichier piégé peut demander jusqu'aux bornes de [`KdfParams::validate`]. Les
//! fichiers créés par l'interface ne dépassent jamais le mode paranoïaque. Seule
//! l'ancienne ligne de commande permettait plus : ces fichiers restent lisibles,
//! mais seulement sur demande.

use std::fmt;

use crate::crypto::kdf::KdfParams;

/// Refus d'un fichier plus coûteux que le mode paranoïaque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeavyKdf {
    /// Mémoire demandée, en Kio.
    pub memory_kib: u32,
    /// Nombre de passes demandé.
    pub iterations: u32,
}

impl fmt::Display for HeavyKdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ce fichier demande {} Mio de mémoire et {} passe(s) de calcul, plus que \
             cryptfile n'en utilise. Il est peut-être piégé",
            self.memory_kib.div_ceil(1024),
            self.iterations
        )
    }
}

impl std::error::Error for HeavyKdf {}

/// Refuse des réglages plus coûteux que le mode paranoïaque, en mémoire ou en
/// calcul (mémoire × passes).
///
/// # Errors
///
/// Retourne le coût demandé s'il dépasse celui du mode paranoïaque.
pub fn ensure_usual(params: &KdfParams) -> Result<(), HeavyKdf> {
    let max = KdfParams::paranoid();
    let work = |p: &KdfParams| u64::from(p.memory_kib).saturating_mul(p.iterations.into());
    if params.memory_kib <= max.memory_kib && work(params) <= work(&max) {
        return Ok(());
    }
    Err(HeavyKdf {
        memory_kib: params.memory_kib,
        iterations: params.iterations,
    })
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
        assert_eq!(ensure_usual(&KdfParams::standard()), Ok(()));
        assert_eq!(ensure_usual(&KdfParams::paranoid()), Ok(()));
        assert_eq!(ensure_usual(&params(64, MAX_ITERATIONS)), Ok(()));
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
            assert!(ensure_usual(&heavy).is_err(), "{heavy:?}");
        }
    }

    #[test]
    fn message_gives_the_cost() {
        let error = ensure_usual(&params(MAX_MEMORY_KIB, 64)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("4096 Mio de mémoire et 64 passe")
        );
    }
}
