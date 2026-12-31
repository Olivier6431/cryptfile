# cryptfile

Logiciel graphique de chiffrement de fichiers et de dossiers par mot de passe,
écrit en Rust.

> ⚠️ **Projet en développement (0.1.0), sans audit de sécurité externe.**
> Lisez les [limites connues](#limites-connues) avant de l'utiliser, et gardez
> toujours une sauvegarde de vos fichiers importants.

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Options](#options)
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

Le programme est créé dans `target/release/` : `cryptfile` (`cryptfile.exe` sous
Windows). Pour le compiler et l'ouvrir directement : `cargo run --release`.

## Utilisation

1. Glissez un fichier ou un dossier dans la fenêtre.
2. Vérifiez l'action : **Chiffrer**, **Déchiffrer** ou **Supprimer**.
3. Saisissez le mot de passe. Un générateur est inclus pour le chiffrement.
4. Cliquez sur le bouton en bas de la fenêtre.

| Action | Résultat, à côté de l'original |
|---|---|
| Chiffrer `rapport.pdf` | `rapport.pdf.crypt` |
| Chiffrer le dossier `photos` | `photos.crypt`, un seul fichier |
| Déchiffrer `rapport.pdf.crypt` | `rapport.pdf` |
| Déchiffrer un dossier | Chaque fichier `.crypt` du dossier, sur place |

> ⚠️ **Mot de passe ou keyfile perdu = données perdues.** Il n'existe aucun
> moyen de récupération.
>
> Un fichier existant n'est jamais remplacé : déplacez-le d'abord.

**Supprimer** écrase chaque fichier une fois avec des données aléatoires, le
renomme, puis le supprime. Pour un dossier, les sous-dossiers vides restent. C'est
irréversible, et peu efficace sur SSD : voir les [limites connues](#limites-connues).

## Options

| Option | Effet |
|---|---|
| Keyfiles | Fichiers exigés en plus du mot de passe. Cliquez sur **Ajouter**, puis glissez-les |
| L'ordre des keyfiles compte | Il faudra les donner dans le même ordre |
| Chiffrer chaque fichier séparément | Dossier : les noms et l'arborescence restent visibles |
| Compression gzip | Réduit la taille |
| Reed-Solomon | Répare de petites corruptions (environ +6 %) |
| Mode paranoïaque | Double chiffrement et Argon2id renforcé |
| Masquer la taille réelle | Arrondit la taille du fichier |
| Déni plausible | Résultat semblable à des octets aléatoires |
| Supprimer l'original | Seulement après avoir vérifié que le fichier chiffré le restitue |

Au déchiffrement, tout est détecté automatiquement, sauf les keyfiles, à fournir.
Toute suppression demande une confirmation et ne remplace pas une sauvegarde.

### Créer un keyfile

Au chiffrement, cliquez sur **Créer**, puis glissez le dossier où l'enregistrer, sur
une clé USB par exemple. cryptfile y crée un fichier de 32 octets aléatoires, nommé
`keyfile-….key`, et l'utilise pour ce chiffrement. **Faites-en une copie** : sans lui,
le fichier chiffré est irrécupérable, même avec le mot de passe.

### Déni plausible

`rapport.pdf` devient `rapport.pdf.bin`. Donnez-lui ensuite un nom neutre. Comme
rien ne le distingue, choisissez vous-même **Déchiffrer** après l'avoir glissé. Le
résultat porte l'extension `.dec` : remettez l'extension d'origine.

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
- Les métadonnées de l'en-tête, hors déni plausible : usage de cryptfile, options
  choisies, réglages Argon2id et commentaire.
- La taille approximative du contenu, sauf si elle est masquée.

### Bonnes pratiques

- Utilisez un mot de passe long et unique, conservé dans un gestionnaire.
- Rangez les keyfiles ailleurs que les fichiers chiffrés, avec une sauvegarde.
- Vérifiez que le fichier se déchiffre avant de supprimer l'original.
- Activez le chiffrement du disque (BitLocker, LUKS, FileVault).

## Limites connues

- **Anciens fichiers en déni plausible** : ceux créés avant la correction de
  l'enveloppe s'ouvrent toujours, mais un attaquant peut y tester des mots de passe
  sans le keyfile et à moindre coût. Déchiffrez-les puis chiffrez-les à nouveau.
- **Le déni plausible est lent** : il utilise toujours 1 Gio de mémoire.
- **Le déni plausible est fragile** : si les 56 premiers octets sont abîmés, le
  fichier est irrécupérable.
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
