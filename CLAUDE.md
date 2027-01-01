# CLAUDE.md

## Documents

- @README.md : usage et limites connues.
- `technologie.md` : algorithmes, organisation du code. À lire avant de toucher à
  `src/crypto`, `src/format` ou `src/pipeline`.
- `format.md` : contenu et versions des fichiers `.crypt`.
- `verification.md` : garanties, limites et durée de **Vérifier**.
- `deni-plausible.md` : ce que « Rendre méconnaissable » cache ou non, et le format 3
  proposé. Ne l'implémente pas avant la validation externe qui y est décrite.
- `modele-de-menace.md` : attaques prises en compte. À relire et mettre à jour avant
  toute modification cryptographique.
- Mets à jour le document concerné dans le même changement que le code.

## Objectif

- Protéger les fichiers de l'utilisateur par un chiffrement par mot de passe solide.
- Logiciel uniquement graphique : pas de ligne de commande sans demande explicite.
- Renforce l'existant avant d'ajouter des fonctions.
- N'empile pas les technologies : tout nouvel algorithme répond à un besoin démontré.

## Code

- Commentaires, messages et documentation en français ; identifiants en anglais.
- 300 lignes maximum par fichier, documentation et tests compris. Exclus :
  `Cargo.lock`, `LICENSE` (texte officiel) et les fichiers générés.
  - Découpe par responsabilité, jamais en morceaux arbitraires (`part1.rs`).
  - Ne compacte pas le code et ne supprime pas de tests pour tenir la limite.
  - Fais le découpage à part, sans changer le comportement.
- Rust idiomatique : Rust API Guidelines et Rust Style Guide.
- Pas de `unwrap()`, `expect()` ni `unsafe` hors des tests, sauf raison écrite dans
  le code.
- Pas d'allocation ni de clonage inutile.
- Documente les API publiques.
- Teste chaque fonction, cas d'erreur compris.
- Ne désactive un avertissement Clippy qu'avec une justification.

## Règles de sécurité

- **Bibliothèques** : reconnues, maintenues et, si possible, auditées. Pas de
  cryptographie maison, pas de primitive obsolète.
- **Chiffrement** : toujours authentifié (AEAD). Ne combine pas d'algorithmes sans
  justification documentée.
- **Aléa** : `OsRng`. Ne réutilise jamais un couple clé/nonce.
- **Secrets** : dans `Secret` ou `Zeroizing`. Jamais en dur, dans un log ou dans une
  erreur.
- **Canaux auxiliaires** : compare tags et hachages avec `subtle`, en temps constant.
- **Fichiers lus** : tous hostiles. Borne les tailles avant d'allouer.
- **Échec** : ne laisse rien d'incomplet et garde la source.
- **Suppression** : seulement une fois la sortie complète et synchronisée.
- **Argon2id** : n'affaiblis pas les réglages par défaut.
- **Principes** : sécurité dès la conception et par défaut, défense en profondeur,
  moindre privilège, algorithmes remplaçables. Rien ne repose sur le secret du code
  (Kerckhoffs).
- **Priorité** : la sécurité passe avant les performances.
- **Corrections** : chacune vient avec un test qui échoue sans elle.

## Format de fichier

- Les fichiers v2 restent déchiffrables.
- Tout changement de format incrémente la version.
- Le déni plausible n'a pas de version lisible : essaie aussi l'ancien format.
- Ne régénère pas `tests/fixtures/` : ajoutes-y un fichier par nouveau format.

## Avant une modification cryptographique

1. Définis le besoin et mets à jour le modèle de menace.
2. Consulte les normes, leur version en vigueur et les publications utiles.
3. Vérifie les failles connues des dépendances.
4. Documente le choix, ses risques et ses limites.
5. Teste avec des vecteurs officiels, les cas limites et les erreurs.
6. Demande une revue de sécurité si la modification est sensible.

## Références

- **Normes** :
  - AES : FIPS 197 ; AES-GCM : SP 800-38D
  - ChaCha20-Poly1305 : RFC 8439
  - Argon2 : RFC 9106 ; HKDF : RFC 5869
  - SHA-2 : FIPS 180-4 ; SHA-3 : FIPS 202
  - Clés : SP 800-57 ; aléa : SP 800-90
  - Post-quantique : FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA)
- **Organismes** : [NIST](https://csrc.nist.gov/), [ANSSI](https://cyber.gouv.fr/),
  [IETF](https://www.rfc-editor.org/), [ENISA](https://www.enisa.europa.eu/),
  [OWASP](https://owasp.org/).
- **Rust** : [RustCrypto](https://github.com/RustCrypto),
  [RustSec](https://rustsec.org/).
- **Recherche** : [IACR](https://eprint.iacr.org/) ; Aumasson, Wong, Bernstein,
  Pornin, Boneh, Green, Schneier. Elle complète les normes sans les remplacer.

## Honnêteté

- N'invente jamais une référence, une norme, un résultat de test ou un audit.
- Signale toute incertitude cryptographique au lieu d'improviser une solution.
- Ne présente jamais le logiciel comme inviolable, certifié, audité ou
  post-quantique sans preuve indépendante.
- Un audit indépendant est nécessaire avant de protéger des données sensibles.

## Plus tard, peut-être : partage par clé publique

- Ne commence pas sans demande explicite.
- Attends une bibliothèque Rust hybride (X25519 + ML-KEM-768) auditée de façon
  indépendante, au format stabilisé. Au 31 décembre 2026, `ml-kem` et `x-wing` ne
  sont pas audités, et `age` utilise `ml-kem`.
- Hybride obligatoire, jamais ML-KEM seul (position de l'ANSSI et du BSI).

## Avant de terminer une tâche

- Lance ces commandes et corrige toutes les erreurs et tous les avertissements, ou
  justifie l'exception :

  ```sh
  cargo fmt --check
  cargo clippy --all-targets --all-features -- -D warnings
  cargo test
  cargo audit
  ```

- Essaie cryptfile uniquement sur des fichiers jetables.
