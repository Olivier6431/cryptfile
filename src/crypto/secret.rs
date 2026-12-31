//! Matériel de clé résident en mémoire verrouillée.
//!
//! [`Secret<N>`] stocke `N` octets sensibles dans une allocation sur le tas
//! dont les pages sont **verrouillées** (best-effort) via `region` :
//! `VirtualLock` sous Windows, `mlock` sous Unix. Le verrouillage empêche le
//! noyau de faire migrer ces pages vers le fichier d'échange (swap), où les clés
//! survivraient en clair. Il ne protège **pas** de la veille prolongée, qui
//! copie toute la mémoire sur le disque.
//!
//! À la libération, les octets sont zéroïsés. Le verrouillage, lui, n'est
//! **jamais explicitement défait** : le `LockGuard` de `region` est
//! volontairement « oublié » (`mem::forget`) car il *panique* si la page a
//! déjà été déverrouillée par un autre `Secret` partageant la même page de
//! 4 Kio — cas courant, plusieurs clés de 32 octets tenant sur une page. Les
//! pages restent donc résidentes jusqu'à la fin du processus, ce qui couvre
//! exactement la fenêtre où le matériel de clé vit en mémoire.
//!
//! Le verrouillage est best-effort : s'il échoue (quota `RLIMIT_MEMLOCK`
//! épuisé, working-set minimal atteint…), le secret reste utilisable — la
//! zéroïsation, elle, est toujours effective.

use std::ops::{Deref, DerefMut};

use zeroize::Zeroize;

/// Tampon de `N` octets sensibles, sur pages verrouillées et zéroïsé à la fin.
///
/// Volontairement **sans** `Debug`, `Clone` ni `Display` : le contenu ne doit
/// jamais être copié implicitement ni journalisé.
pub struct Secret<const N: usize> {
    // Boxé : adresse stable sur le tas, insensible aux déplacements du `Secret`.
    data: Box<[u8; N]>,
}

impl<const N: usize> Secret<N> {
    /// Enferme `data` dans une page verrouillée. La copie source `data`
    /// reste à la charge de l'appelant (à zéroïser s'il s'agit d'un tampon).
    #[must_use]
    pub fn new(data: [u8; N]) -> Self {
        let mut data = data;
        let mut secret = Self::zeroed();
        secret.data.copy_from_slice(&data);
        data.zeroize();
        secret
    }

    /// Alloue un secret nul, à remplir sur place : aucune copie intermédiaire.
    #[must_use]
    pub fn zeroed() -> Self {
        let data = Box::new([0u8; N]);
        // Verrouille la page ; le guard est oublié pour ne jamais déverrouiller
        // (voir la doc du module : le déverrouillage panique sur page partagée).
        if let Ok(guard) = region::lock(data.as_ptr(), N) {
            std::mem::forget(guard);
        }
        Self { data }
    }

    /// Construit depuis un slice de longueur exactement `N`.
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        let mut secret = Self::zeroed();
        secret.data.copy_from_slice(slice);
        secret
    }
}

impl<const N: usize> Deref for Secret<N> {
    type Target = [u8; N];
    fn deref(&self) -> &[u8; N] {
        &self.data
    }
}

impl<const N: usize> DerefMut for Secret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.data
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        // Zéroïsation pendant que la page est encore verrouillée (jamais
        // déverrouillée explicitement — voir la doc du module).
        self.data.zeroize();
    }
}

// ─── Nettoyage de la pile ─────────────────────────────────────────────────────

/// Profondeur de pile effacée après un calcul sensible.
const STACK_WIPE_BYTES: usize = 64 * 1024;

/// Exécute `f`, puis efface la zone de pile qu'elle a utilisée.
///
/// Les bibliothèques laissent des copies de clés dans leurs variables locales,
/// hors de portée de `zeroize`. Même principe que `sodium_stackzero` de
/// libsodium. Effacement au mieux : les registres et les copies faites par le
/// système ne sont pas couverts.
///
/// Un secret retourné par `f` doit être sur le tas ([`Secret`], `Box`) : sinon,
/// ses propres déplacements laisseraient de nouvelles copies.
#[inline(never)]
pub fn with_clean_stack<T>(f: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn call<T>(f: impl FnOnce() -> T) -> T {
        f()
    }

    // Occuper la pile est justement le but de ce tampon.
    #[allow(clippy::large_stack_arrays)]
    #[inline(never)]
    fn wipe() {
        let mut stack = [0u8; STACK_WIPE_BYTES];
        stack.zeroize();
        std::hint::black_box(&stack);
    }

    let result = call(f);
    wipe();
    result
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_reads_back() {
        let s = Secret::new([0xABu8; 32]);
        assert_eq!(&s[..], &[0xABu8; 32][..]);
    }

    #[test]
    fn from_slice_matches() {
        let src = [7u8; 16];
        let s = Secret::<16>::from_slice(&src);
        assert_eq!(&s[..], &src[..]);
    }

    #[test]
    fn deref_mut_allows_mutation() {
        let mut s = Secret::new([0u8; 8]);
        s[0] = 0xFF;
        assert_eq!(s[0], 0xFF);
    }
}
