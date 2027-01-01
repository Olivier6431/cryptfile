# Format des fichiers chiffrés

Ce document décrit le contenu d'un fichier `.crypt` et les versions qui existent. Les
algorithmes sont dans [technologie.md](technologie.md).

## Trois choses à ne pas confondre

| | Valeur actuelle | Où la trouver | Quand elle change |
|---|---|---|---|
| **Version du logiciel** | 0.1.0 | `Cargo.toml` | À chaque publication du programme |
| **Version du format `.crypt`** | 2 | En-tête de chaque fichier | Seulement si le contenu du fichier s'organise autrement |
| **Enveloppe du déni plausible** | La seconde | Nulle part : rien ne doit la trahir | Seulement si le déni plausible change |

Ces trois numéros sont indépendants :

- Une nouvelle version du logiciel ne change pas forcément le format. cryptfile 1.0
  pourrait donc encore écrire des fichiers au format 2.
- La version du logiciel n'est jamais écrite dans un fichier chiffré.
- L'enveloppe est une couche ajoutée **autour** d'un fichier au format 2. Changer
  d'enveloppe n'a pas changé le format.

## Ce que cryptfile sait ouvrir

| Fichier | Créé par cryptfile aujourd'hui | Ouvert et vérifié |
|---|---|---|
| Format 2 | Oui | Oui |
| Format 2, enveloppe actuelle | Oui, avec « Rendre méconnaissable » | Oui |
| Format 2, ancienne enveloppe | Non, elle protégeait moins bien | Oui, essayée automatiquement |
| Autre numéro de format | Non | Non : « Version non supportée » |

Un numéro de format inconnu ne veut pas dire que le fichier est abîmé : il a peut-être
été créé par une version plus récente. **Vérifier** répond alors « Vérification
impossible ».

`tests/fixtures/` garde un fichier de chaque sorte. Les noms `deniable_v1` et
`deniable_v2` y désignent l'ancienne enveloppe et l'actuelle, **pas** le format.

## Les deux enveloppes du déni plausible

| | Ancienne | Actuelle |
|---|---|---|
| Sa clé dépend | Du mot de passe seul | Du mot de passe et des fichiers-clés |
| Réglages Argon2id | Standard (256 Mio, 4 passes) | Paranoïaques (1 Gio, 8 passes) |
| Contenu | Un fichier au format 2 | Un fichier au format 2 |

Avec l'ancienne, un attaquant peut tester des mots de passe sans le fichier-clé et à
moindre coût. Déchiffrez ces fichiers, puis chiffrez-les à nouveau.

Rien n'indique l'enveloppe utilisée, ni même qu'il y en a une. cryptfile essaie donc
l'actuelle, puis l'ancienne. Pour la même raison, un mauvais mot de passe, un fichier
quelconque et un début abîmé donnent le même message.

Un format 3, qui cacherait aussi la taille, est proposé mais pas réalisé : voir
[deni-plausible.md](deni-plausible.md#proposition--cacher-aussi-la-taille-non-réalisée).

## Contenu du format 2

Entiers en little-endian :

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

## Faire évoluer le format

- Tout changement incrompatible incrémente la version du format.
- Les fichiers au format 2 restent lisibles.
- Une nouvelle enveloppe doit être essayée en premier, puis les anciennes.
- Ajoutez un fichier à `tests/fixtures/`, sans régénérer les autres.
