# CLAUDE.md

- Usage et limites connues : @README.md
- Algorithmes, dépendances, format et organisation du code : `technologie.md`, à
  lire avant de toucher à `src/crypto`, `src/format` ou `src/pipeline`.

Mets à jour le document concerné dans le même changement que le code. Commentaires,
messages et documentation en français ; identifiants en anglais.

## 300 lignes maximum par fichier

- S'applique au code et à la documentation, **tests compris**. Exclus :
  `Cargo.lock` et les fichiers générés.
- Découpe par responsabilité, jamais en morceaux arbitraires (`part1.rs`). Les
  tests peuvent aller dans un sous-module (`decrypt/tests.rs`).
- Ne compacte pas le code et ne supprime pas de tests pour tenir la limite.
- Un découpage ne change pas le comportement : fais-le à part des autres
  changements.

À découper avant d'y ajouter du code (retire les fichiers devenus conformes) :
`pipeline/decrypt.rs`, `pipeline/encrypt.rs`, `bin/gui.rs`, `main.rs`,
`format/header.rs`, `util/secure_delete.rs`, `format/ecc.rs`.

## Objectif : post-quantique (à faire)

Ajouter un chiffrement par clé publique, en gardant le mot de passe, qui résiste
déjà aux attaques quantiques connues.

- Hybride X25519 + ML-KEM-768 (X-Wing), jamais ML-KEM seul.
- Compare les crates `age` et `x-wing`, puis fais valider le choix par
  l'utilisateur avant de coder.
- Clés privées chiffrées par mot de passe sur le disque.
- Ne présente pas le projet comme post-quantique avant que ce soit testé.

## Règles de sécurité

- Pas de cryptographie maison : utilise des bibliothèques maintenues.
- Les fichiers v2 restent déchiffrables. Tout changement de format incrémente la
  version ; `--deniable` n'en a pas de lisible, donc essaie aussi l'ancien format.
- Aléa : `OsRng`. Ne réutilise jamais un couple clé/nonce.
- Secrets dans `Secret` ou `Zeroizing`, jamais dans un log ou une erreur.
- Compare tags et hachages avec `subtle`.
- Tout fichier lu est hostile : borne les tailles avant d'allouer, pas de `unwrap`
  sur des données lues.
- Ne supprime une source qu'une fois la sortie complète et synchronisée.
- N'affaiblis pas les réglages Argon2id par défaut.
- Chaque correction de sécurité vient avec un test qui échoue sans elle.

## Avant de terminer

Lance `cargo test`, `cargo clippy --all-targets` et `cargo audit` : aucun nouvel
avertissement ni nouvelle vulnérabilité. Essaie les commandes uniquement sur des
fichiers jetables.
