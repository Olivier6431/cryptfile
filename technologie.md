# Technologies de cryptfile

Ce document explique les technologies employées et leur rôle. Pour utiliser le
programme, voir le [README](README.md).

## Vue d'ensemble

| Domaine | Choix |
|---|---|
| Langage | Rust, édition 2024 |
| Chiffrement | XChaCha20-Poly1305, plus AES-256-GCM en mode paranoïaque |
| Mot de passe vers clé | Argon2id |
| Interface graphique | `eframe` / `egui` |

Rust évite par conception une grande partie des erreurs mémoire, fréquentes dans
les logiciels de sécurité écrits en C ou C++.

## Du mot de passe au fichier chiffré

```text
mot de passe + sel ── Argon2id ──► clé maître
                                      │
keyfiles ──────────── SHA3-256 ──► XOR (si keyfiles)
                                      │
                               HKDF-SHA3-256
                 ┌────────────────────┼────────────────────┐
           clé XChaCha20           clé AES             clé BLAKE3
                 │           (mode paranoïaque)            │
                 └── chiffrement des blocs ──┘    authentification globale
```

Les sels et les nonces de départ sont tirés au hasard pour chaque fichier.
Chiffrer deux fois le même fichier donne donc deux résultats différents.

## Cryptographie

| Technologie | Crate | Rôle |
|---|---|---|
| XChaCha20-Poly1305 | `chacha20poly1305` | Chiffre et authentifie chaque bloc de 1 Mio |
| AES-256-GCM | `aes-gcm` | Première couche du mode paranoïaque |
| XChaCha20 | `chacha20` | Enveloppe du déni plausible |
| Argon2id | `argon2` | Rend chaque essai de mot de passe coûteux |
| HKDF-SHA3-256 | `hkdf`, `sha3` | Dérive une clé distincte par usage |
| SHA3-256 | `sha3` | Hache les keyfiles |
| BLAKE3 avec clé | `blake3` | Authentifie l'en-tête et tous les blocs |
| Aléa du système | `rand` (`OsRng`) | Sels, nonces, mots de passe générés |

### Pourquoi ces choix

- **XChaCha20-Poly1305** : rapide sans matériel dédié. Son nonce de 24 octets
  peut être tiré au hasard sans risque réaliste de collision.
- **AES-256-GCM en plus** : si l'un des deux algorithmes était cassé, l'autre
  protégerait encore le contenu.
- **Argon2id** : gourmand en mémoire, ce qui freine les attaques par carte
  graphique.
- **Numéro de bloc authentifié** : empêche de déplacer des blocs. Le tag BLAKE3
  final détecte en plus un fichier tronqué ou un en-tête modifié.

### Normes et statut de chaque choix

| Choix | Référence | Statut |
|---|---|---|
| AES-256-GCM | FIPS 197, NIST SP 800-38D | Norme |
| ChaCha20-Poly1305 | RFC 8439 | RFC |
| XChaCha20 (nonce de 24 octets) | `draft-irtf-cfrg-xchacha-03` | **Brouillon expiré en 2020, jamais devenu une RFC** |
| Argon2id | RFC 9106 | RFC |
| HKDF | RFC 5869 | RFC, avec HMAC-SHA3-256 au lieu de SHA-2 |
| SHA3-256 | FIPS 202 | Norme |
| BLAKE3 | Publication de ses auteurs | **Pas une norme** |

- **XChaCha20** est gardé malgré son statut : il est très utilisé, notamment par
  libsodium, et prolonge ChaCha20 sans changer son cœur. AES-GCM seul aurait un
  nonce de 12 octets, moins confortable à tirer au hasard.
- **BLAKE3** sert à l'intégrité globale, en plus du tag de chaque bloc. Le
  chiffrement ne repose pas sur lui.
- **Nonces** : le premier est aléatoire, puis augmente de 1 à chaque bloc. Les sels
  étant propres à chaque fichier, une clé ne sert qu'à un seul fichier.
- **Keyfiles** : leur empreinte SHA3-256 est combinée par XOR à la sortie
  d'Argon2id, puis tout passe par HKDF. Sans l'un des deux secrets, la clé reste
  inconnue. C'est un assemblage propre à cryptfile, **à faire relire en priorité
  lors d'un audit**.
- **Keyfiles créés par cryptfile** : 32 octets tirés avec `OsRng`, soit 256 bits, la
  taille des clés. N'importe quel autre fichier convient aussi, s'il ne change jamais
  et n'est pas public.
- **ANSSI et BSI** : le guide du BSI (TR-02102-1, 2026) ne cite ni ChaCha20 ni
  X25519. cryptfile ne peut donc pas s'en réclamer.

### Réglages Argon2id

| Mode | Mémoire | Passes | Parallélisme |
|---|---|---|---|
| Standard | 256 Mio | 4 | 4 |
| Paranoïaque | 1 Gio | 8 | 8 |

À titre de comparaison, la RFC 9106 recommande 64 Mio et 3 passes quand la mémoire
est limitée, et l'[OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
demande au moins 19 Mio et 2 passes. Le premier choix de la RFC, 2 Gio et 1 passe, utilise
plus de mémoire que le mode standard.

Les réglages sont lus dans l'en-tête avant toute authentification : un fichier piégé
pourrait épuiser la mémoire. Au-delà du coût du mode paranoïaque (1 Gio, ou 8 Gio en
mémoire × passes), le fichier est donc refusé avant ce calcul, sauf accord explicite.
Avec le déni plausible, ouvrir l'enveloppe pour lire ces réglages utilise déjà 1 Gio.
Dans un dossier, les fichiers refusés sont nommés avant de commencer, sauf ceux en
déni plausible, refusés à leur tour.

L'accord (`CostPolicy::Accepted`) porte sur les fichiers affichés, au coût affiché : un
autre sel ou d'autres réglages sont de nouveau refusés. Il sert une seule fois, et
disparaît si la liste change. Il garde lisibles les fichiers de
l'ancienne ligne de commande, qui permettait plus. Au-delà de 4 Gio, 64 passes ou un
parallélisme de 64, le refus est définitif (`src/crypto/cost.rs` et `kdf.rs`).

- **Parallélisme** : il n'ajoute aucun coût, car le calcul utilise un seul cœur.
  Activer l'option `parallel` de la crate `argon2` demanderait de revoir ce contrôle.
- **Mémoire insuffisante** : l'opération échoue sans rien laisser
  (`tests/memory_shortage.rs`). Sous Linux, le système peut toutefois accepter la
  demande, puis arrêter le programme.
- **Une opération à la fois** : une fenêtre ne lance jamais deux calculs ensemble.

### Enveloppe du déni plausible

Sa clé dépend du mot de passe et des keyfiles, toujours avec les réglages
paranoïaques : aucun réglage ne peut être écrit en clair dans le fichier. Tester
un mot de passe sur l'enveloppe coûte ainsi au moins autant que sur le contenu.

L'ancienne enveloppe (mot de passe seul, réglages standard) n'est plus produite,
mais elle est essayée automatiquement au déchiffrement, après l'actuelle. Si la mémoire
manque pour l'actuelle (1 Gio), l'ancienne (256 Mio) est quand même essayée. Si elle ne
s'ouvre pas non plus, l'erreur parle de la mémoire, pas du mot de passe : le format
actuel n'a pas pu être essayé. Aucun réglage n'est réduit.

## Protection des secrets en mémoire

| Crate | Rôle |
|---|---|
| `zeroize` | Efface les clés, mots de passe et blocs en clair après usage |
| `zeroizing-alloc` | Efface toute mémoire rendue par le programme, bibliothèques comprises |
| `region` | Tente d'empêcher l'écriture des clés dans le fichier d'échange |
| `subtle` | Compare les empreintes en temps constant |

Les bibliothèques gardent aussi des copies temporaires des clés. Trois mesures
les effacent :

- l'option `zeroize` des bibliothèques cryptographiques est activée ;
- la mémoire de travail d'Argon2id est fournie puis effacée par cryptfile, car la
  crate `argon2` libère la sienne sans l'effacer ;
- la pile est nettoyée après chaque calcul de clé (`with_clean_stack`), comme le
  fait `sodium_stackzero` dans libsodium.

`tests/memory_wipe.rs` cherche les clés dans la mémoire libérée et, sous Windows,
sur la pile.

Ces protections restent partielles. La saisie du mot de passe, l'interface
graphique et le presse-papiers peuvent garder leurs propres copies tant que le programme
est ouvert. Les registres du processeur et la veille prolongée ne sont pas couverts. Le
cas du contenu des fichiers est décrit dans
[protection-des-fichiers.md](protection-des-fichiers.md).

`zeroizing-alloc` est publiée par 1Password. Aucun audit public n'est connu.

## Fichiers et données

| Technologie | Crate | Rôle |
|---|---|---|
| Reed-Solomon | `reed-solomon` | Ajoute 8 octets par bloc de 128 et répare jusqu'à 4 octets abîmés |
| gzip | `flate2` | Compression avant chiffrement |
| tar | `tar` | Regroupe un dossier en un seul flux |
| Parcours de dossiers | `walkdir` | Liste les fichiers à traiter |
| Padmé | code interne | Arrondit la taille du fichier pour la masquer |

À l'aller, l'archive tar passe directement en mémoire vers le chiffrement : elle
n'est jamais écrite en clair sur le disque.

L'ordre des lectures, les fichiers temporaires, l'espace disque et la suppression sont
décrits dans [protection-des-fichiers.md](protection-des-fichiers.md).

### Vérification seule

`check_integrity` (`src/pipeline/decrypt/check.rs`) partage le code du déchiffrement :
authentification de tout le fichier, puis seconde lecture qui déchiffre, décompresse et
parcourt l'archive en mémoire. « Intact » couvre :
- l'en-tête et tous les blocs, authentifiés deux fois (MAC global) ;
- le déchiffrement de chaque bloc et son tag AEAD ;
- la décompression jusqu'au bout, somme de contrôle gzip comprise ;
- la structure de l'archive, élément par élément, jusqu'à la fin des données.

Le remplissage (Padmé), et les noms ou liens refusés à l'extraction, ne sont pas couverts.
Seule une erreur du contenu donne « illisible ». Une erreur du système, une version inconnue,
un fichier modifié entre-temps, un mot de passe refusé ou une annulation n'y suffisent pas.

### Publication

Une sortie n'est annoncée comme réussie qu'une fois synchronisée : fichiers, dossiers, puis
nom définitif (`src/pipeline/output/durable.rs`). `PublicationError` distingue une sortie
publiée à la durabilité incertaine et un état inconnu ; toute autre erreur signifie qu'elle
n'est pas publiée. Les garanties de chaque système, et leurs limites, sont dans
[protection-des-fichiers.md](protection-des-fichiers.md#durabilité-dune-sortie).

## Interface et outils

| Crate | Rôle |
|---|---|
| `indicatif` | Suivi de la progression |
| `fs4` | Espace disque libre, absent de la bibliothèque standard |
| `rustix` | Fichier temporaire sans nom sous Linux, sans `unsafe` ici |
| `winapi-util` | Identité d'un fichier sous Windows, sans `unsafe` ici |
| `eframe` | Fenêtre et interface graphique, affichage par `glow` (OpenGL) |
| `rfd` | Fenêtres « Choisir un fichier » du système |
| `anyhow` | Messages d'erreur avec contexte |
| `bitflags` | Options stockées dans l'en-tête |
| `tempfile` | Fichiers jetables pour les tests |

## Format de fichier

Version 2, entiers en little-endian :

```text
En-tête   identifiant, version, options, commentaire, réglages Argon2id,
          sels, nonces, hachages de vérification, somme de contrôle
Blocs     [longueur][données chiffrées]   répété pour chaque Mio
Tag       32 octets, BLAKE3 avec clé
Padding   présent uniquement si la taille est masquée
```

L'en-tête est toujours protégé par Reed-Solomon, les blocs seulement avec
l'option. Avec le déni plausible, l'ensemble est chiffré une seconde fois et
précédé d'un sel et d'un nonce, soit 56 octets.

`decrypt` retourne le nombre de blocs réparés, que l'interface signale. Un fichier
déjà abîmé juste après son chiffrement bloque la suppression de l'original.

Le détail des champs est dans `src/format/header.rs`.

## Organisation du code

```text
src/
├── gui/          interface graphique, seul programme
├── crypto/       chiffrement, clés, keyfiles, enveloppe déniable
├── format/       en-tête et Reed-Solomon
├── pipeline/     chiffrement, déchiffrement, archivage, vérification, sorties
└── util/         verrouillage, suppression, synchronisation et annulation
```

`tests/fixtures/` contient des fichiers créés par d'anciennes versions, pour
vérifier qu'ils restent lisibles. Il ne faut pas les régénérer.

`tests/vectors/` contient des résultats publiés par le NIST, les RFC, Wycheproof et
les auteurs des algorithmes. Chaque fichier indique sa source.

## Contrôle qualité

| Outil | Rôle |
|---|---|
| `cargo test` | Tests automatiques, dont les vecteurs officiels |
| `cargo fuzz` | Fichiers piégés générés automatiquement (voir ci-dessous) |
| `cargo clippy` | Erreurs courantes et style |
| `cargo audit` | Failles connues dans les dépendances |
| `cargo deny` | Failles, sources et licences des dépendances |

### Fuzzing

`fuzz/` est un projet séparé, qui cherche des entrées faisant échouer ces règles :

| Cible | Règle vérifiée |
|---|---|
| `header` | Un en-tête accepté est identique une fois réécrit |
| `reed_solomon` | Jusqu'à 4 octets abîmés par bloc sont toujours réparés |
| `file` | Un fichier modifié est refusé, ou rend le contenu exact |
| `archive` | Une archive piégée n'écrit rien hors du dossier de sortie |

```sh
rustup toolchain install nightly --profile minimal
cargo install --locked cargo-fuzz
cargo +nightly fuzz run file -- -max_total_time=600 -max_len=2048 -len_control=0
```

Sous Windows, le dossier de `clang_rt.asan_dynamic-x86_64.dll`, fourni avec Visual
Studio, doit être dans le `PATH`. `tests/hostile_files.rs` reprend une partie de ces
contrôles dans `cargo test`.

**Après avoir modifié une cible, vérifiez qu'elle détecte un défaut** : retirez par
exemple le contrôle du MAC global dans une copie du projet. Une cible qui ne trouve
rien peut simplement mal tester.

Non couverts : les liens symboliques sous Linux et macOS, les fichiers de plusieurs
blocs et l'enveloppe du déni plausible, trop lente à tester ainsi (1 Gio par essai).

## Et le post-quantique ?

Le chiffrement par mot de passe utilise des clés symétriques de 256 bits. Ce
niveau est jugé sûr face aux attaques quantiques connues par le
[NIST](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs) et conseillé
par l'[ANSSI](https://messervices.cyber.gouv.fr/documents-guides/follow_up_position_paper_on_post_quantum_cryptography.pdf).
Un mot de passe faible reste faible dans tous les cas.

Les algorithmes post-quantiques comme ML-KEM servent aux clés publiques, donc au
partage de fichiers, que cryptfile ne propose pas. Le sujet sera réétudié si le
partage est ajouté un jour.
