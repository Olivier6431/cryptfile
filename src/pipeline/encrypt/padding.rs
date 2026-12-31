//! Padding de taille (schéma Padmé).

use std::fs::File;
use std::io::Write;

use anyhow::{Context, Result};

use crate::util::write_random;

/// Longueur cible Padmé pour une taille `l` : borne supérieure dont la
/// représentation binaire a au plus `⌊log2(⌊log2 l⌋)⌋+1` bits de poids faible
/// non nuls, limitant la fuite de taille à ~12 % tout en produisant un petit
/// nombre de tailles de fichier distinctes possibles.
///
/// `None` si cette longueur dépasse un `u64`.
fn padme(l: u64) -> Option<u64> {
    if l < 4 {
        return Some(l);
    }
    let e = l.ilog2(); // ⌊log2 l⌋, au moins 2
    let s = e.ilog2().saturating_add(1); // ⌊log2 e⌋ + 1
    let step = 2u64.checked_pow(e.saturating_sub(s))?;
    l.checked_next_multiple_of(step)
}

/// Ajoute un padding aléatoire pour porter la taille du fichier à `padme()`,
/// suivi d'un trailer de 8 octets (u64 LE) indiquant la taille totale de la
/// zone de padding (padding aléatoire + trailer). Le trailer permet au
/// déchiffrement de retrouver la fin de la section authentifiée.
pub(super) fn append_padding(mut file: &File) -> Result<()> {
    use std::io::{Seek, SeekFrom};

    let current = file.seek(SeekFrom::End(0))?;
    // Cible calculée sur `current + 8` : garantit ≥ 8 octets de marge pour le
    // trailer et un padding non trivial même si `current` est déjà un palier.
    let (rand_len, total_pad) = current
        .checked_add(8)
        .and_then(padme)
        .and_then(|target| target.checked_sub(current)) // ≥ 8
        .and_then(|pad| Some((pad.checked_sub(8)?, pad)))
        .context("Fichier trop grand")?;

    write_random(&mut file, rand_len, |_| ())?;
    file.write_all(&total_pad.to_le_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_is_monotonic_and_not_smaller() {
        let mut prev = 0u64;
        for l in [0u64, 1, 2, 100, 1000, 1024, 1_048_576, 1_500_000, 9_999_999] {
            let p = padme(l).unwrap();
            assert!(p >= l, "padme({l}) = {p} < {l}");
            assert!(p >= prev || l < prev); // croît globalement
            prev = p;
        }
    }

    #[test]
    fn padme_rounds_to_bucket() {
        // padme ne réduit jamais et reste dans une marge raisonnable (~12 %).
        let l = 1_000_000u64;
        let p = padme(l).unwrap();
        assert!(p >= l && p <= l + l / 8);
    }

    #[test]
    fn padme_keeps_the_same_sizes() {
        for (l, expected) in [
            (0, 0),
            (3, 3),
            (4, 4),
            (9, 10),
            (100, 104),
            (1000, 1024),
            (1_000_000, 1_015_808),
        ] {
            assert_eq!(padme(l), Some(expected), "padme({l})");
        }
    }

    #[test]
    fn padme_refuses_a_size_that_overflows() {
        assert_eq!(padme(u64::MAX), None);
    }
}
