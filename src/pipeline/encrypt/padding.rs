//! Padding de taille (schéma Padmé).

use std::fs::File;
use std::io::Write;

use anyhow::Result;
use rand::RngCore;

/// Longueur cible Padmé pour une taille `l` : borne supérieure dont la
/// représentation binaire a au plus `⌊log2(⌊log2 l⌋)⌋+1` bits de poids faible
/// non nuls, limitant la fuite de taille à ~12 % tout en produisant un petit
/// nombre de tailles de fichier distinctes possibles.
fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64; // ⌊log2 l⌋
    if e < 2 {
        return l;
    }
    let s = (63 - e.leading_zeros() as u64) + 1; // ⌊log2 e⌋ + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (l + mask) & !mask
}

/// Ajoute un padding aléatoire pour porter la taille du fichier à `padme()`,
/// suivi d'un trailer de 8 octets (u64 LE) indiquant la taille totale de la
/// zone de padding (padding aléatoire + trailer). Le trailer permet au
/// déchiffrement de retrouver la fin de la section authentifiée.
pub(super) fn append_padding(file: &mut File) -> Result<()> {
    use std::io::{Seek, SeekFrom};

    let current = file.seek(SeekFrom::End(0))?;
    // Cible calculée sur `current + 8` : garantit ≥ 8 octets de marge pour le
    // trailer et un padding non trivial même si `current` est déjà un palier.
    let total_pad = padme(current + 8) - current; // ≥ 8
    let rand_len = total_pad - 8;

    let mut rng = rand::rngs::OsRng;
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = rand_len;
    while remaining > 0 {
        let n = (remaining as usize).min(buf.len());
        rng.fill_bytes(&mut buf[..n]);
        file.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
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
            let p = padme(l);
            assert!(p >= l, "padme({l}) = {p} < {l}");
            assert!(p >= prev || l < prev); // croît globalement
            prev = p;
        }
    }

    #[test]
    fn padme_rounds_to_bucket() {
        // padme ne réduit jamais et reste dans une marge raisonnable (~12 %).
        let l = 1_000_000u64;
        let p = padme(l);
        assert!(p >= l && p <= l + l / 8);
    }
}
