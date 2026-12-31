# cryptfile

Outil de chiffrement de fichiers et de dossiers par mot de passe, écrit en Rust.
Il s'utilise en ligne de commande (`cryptfile`) ou avec une interface graphique
(`cryptfile-gui`).

> ⚠️ **Projet en développement (0.1.0), sans audit de sécurité externe.**
> Lisez les [limites connues](#limites-connues) avant de l'utiliser, et gardez
> toujours une sauvegarde de vos fichiers importants.

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Démarrage rapide](#démarrage-rapide)
- [Ligne de commande](#ligne-de-commande)
- [Interface graphique](#interface-graphique)
- [Sécurité](#sécurité)
- [Limites connues](#limites-connues)
- [Développement](#développement)

## Fonctionnalités

- **Chiffrement authentifié** : XChaCha20-Poly1305. Toute modification du
  fichier chiffré est détectée au déchiffrement.
- **Mot de passe renforcé** : Argon2id, coûteux à attaquer par force brute.
- **Mode paranoïaque** : AES-256-GCM puis XChaCha20-Poly1305, avec un Argon2id
  plus lourd.
- **Keyfiles** : un ou plusieurs fichiers exigés en plus du mot de passe.
- **Dossiers** : regroupés dans un seul fichier chiffré, qui masque les noms et
  l'arborescence.
- **Reed-Solomon** : répare de petites corruptions du fichier chiffré.
- **Compression** gzip et **masquage de la taille** (Padmé).
- **Déni plausible** : sortie sans en-tête reconnaissable.
- **Suppression** des fichiers avec écrasement préalable.

## Installation

Prérequis : [Rust](https://rustup.rs) 1.95 ou plus récent.

```sh
cargo build --release
```

Les deux programmes sont créés dans `target/release/` : `cryptfile` et
`cryptfile-gui` (avec l'extension `.exe` sous Windows).

Les exemples ci-dessous supposent que `cryptfile` est dans votre `PATH`. Sinon,
remplacez `cryptfile` par `cargo run --release --bin cryptfile --`.

## Démarrage rapide

```sh
# Chiffrer : crée rapport.pdf.crypt
cryptfile encrypt rapport.pdf

# Déchiffrer : recrée rapport.pdf
cryptfile decrypt rapport.pdf.crypt
```

Le mot de passe est demandé sans être affiché.

> ⚠️ **Mot de passe ou keyfile perdu = données perdues.** Il n'existe aucun
> moyen de récupération.
>
> Un fichier de sortie existant n'est jamais remplacé, sauf avec `--force`.

## Ligne de commande

### `encrypt` : chiffrer

```sh
cryptfile encrypt <ENTRÉE> [SORTIE] [OPTIONS]
```

Sans `SORTIE`, le résultat est `<ENTRÉE>.crypt`.

| Option | Effet |
|---|---|
| `-k`, `--keyfile <FILE>` | Exige ce keyfile (option répétable) |
| `--keyfile-ordered` | L'ordre des keyfiles compte |
| `-P`, `--paranoid` | Double chiffrement et Argon2id renforcé |
| `-r`, `--reed-solomon` | Ajoute de quoi réparer de petites corruptions (environ +6 %) |
| `-z`, `--compress` | Compresse avant de chiffrer |
| `--pad` | Masque la taille réelle (incompatible avec `--deniable`) |
| `--deniable` | Sortie semblable à des octets aléatoires |
| `--comment <TEXTE>` | Ajoute un commentaire, **lisible par tous** hors mode `--deniable` |
| `--per-file` | Dossier : chiffre chaque fichier séparément |
| `-f`, `--force` | Remplace la sortie si elle existe déjà |
| `-s`, `--shred` | Supprime la source, après avoir vérifié que le fichier chiffré la restitue |
| `--argon2-memory <KIO>` | Mémoire Argon2id, en Kio |
| `--argon2-iter <N>` | Nombre de passes Argon2id |
| `-p`, `--password <MDP>` | Déconseillé : visible dans l'historique et les processus |

Avec `--shred`, l'original est conservé si la vérification échoue. Elle rallonge
l'opération et ne remplace pas une sauvegarde.

Exemples :

```sh
# Dossier complet : crée photos.crypt
cryptfile encrypt photos

# Mot de passe + keyfile, mode paranoïaque
cryptfile encrypt secret.txt --paranoid --keyfile cle.bin

# Archive de longue durée
cryptfile encrypt archive.zip --reed-solomon

# Déni plausible, avec un nom de sortie neutre
cryptfile encrypt secret.txt donnees.bin --deniable
```

### `decrypt` : déchiffrer

```sh
cryptfile decrypt <ENTRÉE> [SORTIE] [OPTIONS]
```

Sans `SORTIE`, le suffixe `.crypt` est retiré. Si le fichier n'a pas ce suffixe,
son extension est remplacée par `.dec`.

| Option | Effet |
|---|---|
| `-k`, `--keyfile <FILE>` | Keyfile utilisé au chiffrement (répétable) |
| `-f`, `--force` | Remplace la sortie si elle existe déjà |
| `-s`, `--shred` | Supprime le fichier chiffré après un déchiffrement réussi |
| `-p`, `--password <MDP>` | Déconseillé, comme pour `encrypt` |

Les autres réglages (mode paranoïaque, compression, ordre des keyfiles, déni
plausible…) sont détectés automatiquement. Si l'ordre des keyfiles compte,
donnez-les dans le même ordre qu'au chiffrement.

```sh
# Restaurer un dossier
cryptfile decrypt photos.crypt photos-restaurees

# Avec un keyfile
cryptfile decrypt secret.txt.crypt --keyfile cle.bin
```

Si `ENTRÉE` est un dossier, tous les fichiers `.crypt` qu'il contient sont
déchiffrés sur place.

### `shred` : supprimer

```sh
cryptfile shred <FICHIERS>...
```

Écrase chaque fichier une fois avec des données aléatoires, le renomme, puis le
supprime. **L'opération est irréversible et ne demande pas de confirmation.**
Son efficacité est limitée sur SSD : voir les [limites connues](#limites-connues).

## Interface graphique

```sh
cargo run --release --bin cryptfile-gui
```

Glissez un fichier ou un dossier dans la fenêtre, choisissez l'action, puis
saisissez le mot de passe. Un générateur de mots de passe est inclus.

Différences avec la ligne de commande :

- Un dossier est chiffré **fichier par fichier** : les noms et l'arborescence
  restent visibles.
- Les keyfiles, `--pad`, `--deniable` et les commentaires ne sont pas proposés.
- Une sortie existante est toujours refusée : déplacez-la d'abord.
- Toute suppression demande une confirmation.

## Sécurité

Les algorithmes, leurs réglages et le format de fichier sont décrits dans
[technologie.md](technologie.md), et les attaques prises en compte dans
[modele-de-menace.md](modele-de-menace.md).

### Ce que cryptfile protège

- Le **contenu** des fichiers si quelqu'un obtient le fichier chiffré.
- Leur **intégrité** : contenu ou en-tête modifié, blocs déplacés et fichier
  tronqué sont refusés.

### Ce que cryptfile ne protège pas

- Un ordinateur infecté (virus, enregistreur de frappe) ou un mot de passe faible.
- Les métadonnées de l'en-tête, hors `--deniable` : usage de cryptfile, options
  choisies, réglages Argon2id et commentaire.
- La taille approximative du contenu, sauf avec `--pad`.

### Bonnes pratiques

- Utilisez un mot de passe long et unique, conservé dans un gestionnaire.
- Rangez les keyfiles ailleurs que les fichiers chiffrés, avec une sauvegarde.
- Vérifiez que le fichier se déchiffre avant de supprimer l'original.
- Activez le chiffrement du disque (BitLocker, LUKS, FileVault).

## Limites connues

- **Anciens fichiers `--deniable`** : ceux créés avant la correction de
  l'enveloppe s'ouvrent toujours, mais un attaquant peut y tester des mots de passe
  sans le keyfile et à moindre coût. Déchiffrez-les puis chiffrez-les à nouveau.
- **`--deniable` est lent** : il utilise toujours 1 Gio de mémoire, et
  `--argon2-memory` et `--argon2-iter` ne peuvent pas dépasser le mode paranoïaque.
- **`--deniable` est fragile** : si les 56 premiers octets sont abîmés, le fichier
  est irrécupérable.
- **Suppression non garantie sur SSD** : le disque peut conserver d'anciennes
  copies des données. Seul le chiffrement du disque protège vraiment.
- **Arrêt brutal pendant un déchiffrement** : il peut laisser en clair un fichier
  `.cryptfile-….tmp` à côté de la sortie, ou un dossier incomplet. Supprimez-les
  alors vous-même.
- **Déchiffrement en deux lectures** : le fichier est entièrement vérifié, puis
  déchiffré. C'est plus sûr, mais plus long sur les gros fichiers.
- **Veille prolongée** : elle copie la mémoire sur le disque, clés comprises.
  Évitez-la pendant une opération, ou activez le chiffrement du disque.

## Développement

L'organisation du code est décrite dans [technologie.md](technologie.md).

```sh
cargo test                   # tests
cargo clippy --all-targets   # analyse du code
cargo audit                  # failles connues dans les dépendances
```

`cargo audit` s'installe avec `cargo install --locked cargo-audit`.

GitHub lance ces contrôles à chaque envoi, sous Windows et Linux, et vérifie les
dépendances chaque lundi (`.github/workflows/`). macOS n'est pas testé.
