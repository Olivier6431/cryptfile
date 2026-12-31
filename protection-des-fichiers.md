# Protection des fichiers de l'utilisateur

Ce document décrit comment cryptfile évite de perdre un fichier ou de laisser des
restes. Les algorithmes sont dans [technologie.md](technologie.md), et les attaques dans
[modele-de-menace.md](modele-de-menace.md).

## Vérifier d'abord, déchiffrer ensuite

Le fichier chiffré est lu deux fois :

1. Le MAC global de tout le fichier est contrôlé, sans rien déchiffrer ni écrire.
2. Les blocs sont déchiffrés en mémoire, puis décompressés ou extraits directement
   à leur place. Chaque tag et le MAC global sont revérifiés, car le fichier a pu
   changer entre-temps.

Argon2id n'est calculé qu'une fois. L'[audit de Picocrypt](https://github.com/Picocrypt/storage/blob/main/Picocrypt.Audit.Report.pdf)
(PCC-004) recommande d'authentifier avant de déchiffrer. Cela évite aussi toute
copie en clair hors de la sortie. En contrepartie, le fichier est lu deux fois.

## Sorties temporaires

Une sortie porte un nom temporaire, `.cryptfile-` suivi de 16 caractères et de `.tmp`,
jusqu'à ce qu'elle soit complète et synchronisée (`src/pipeline/output/pending.rs`).
La synchronisation est décrite [plus bas](#durabilité-dune-sortie).

- **Accès** : sous Linux et macOS, seul l'utilisateur peut la lire jusqu'à sa publication.
  Les droits habituels reviennent juste après : un reste n'est donc jamais lisible par les
  autres. Sous Windows, aucun autre programme ne peut
  ouvrir le fichier en cours ; ses droits sont ceux du dossier. Dans un dossier en cours
  d'extraction, les fichiers déjà écrits ne sont pas verrouillés.
- **Arrêt brutal** : un fichier disparaît avec le programme. Windows le supprime à la
  fermeture (`FILE_FLAG_DELETE_ON_CLOSE`), et sous Linux il n'a aucun nom (`O_TMPFILE`).
  cryptfile essaie d'abord cette méthode sur un fichier vide. macOS, FAT, exFAT et les
  **dossiers** n'en profitent pas.
- **Abandon** : après une erreur ou une annulation, un contenu en clair est écrasé une
  fois avec des données aléatoires, puis supprimé. Cela peut prendre autant de temps que
  son écriture. Un contenu chiffré est seulement supprimé.
- **Nom définitif d'un fichier** : donné par un lien physique, qui échoue si le nom est
  pris. Le fichier final n'apparaît donc que complet. Sans liens physiques (FAT, exFAT),
  un fichier vide réserve le nom juste avant le renommage.
- **Nom définitif d'un dossier** : réservé par un dossier vide, remplacé aussitôt par le
  dossier complet. Sous Windows, un simple renommage pourrait détruire un fichier.
- **Fichier occupé** : sous Windows, un antivirus ouvre souvent un fichier qui vient
  d'être écrit. Le renommage est retenté pendant quelques secondes.
- **Nettoyage impossible** : pour un dossier, le message donne son emplacement.

Après un arrêt brutal, cryptfile ne peut pas nettoyer les autres restes. Quand on
choisit un élément, il cherche ces noms à côté de lui et au premier niveau du dossier
choisi, puis les signale.
**Il ne les supprime jamais seul** : le nom ne prouve pas qu'ils sont à lui, et une autre
fenêtre peut être en train de les écrire.

## Durabilité d'une sortie

Un système garde souvent en mémoire ce qui vient d'être écrit. Avant d'annoncer un
succès, cryptfile demande donc l'écriture sur le disque (`src/pipeline/output/durable.rs`) :

1. chaque fichier, avec ses droits et ses dates ;
2. chaque dossier, même vide, du plus profond au moins profond ;
3. la publication sous le nom définitif ;
4. le dossier parent, qui contient ce nom.

Les étapes 1 et 2 ont lieu avant la publication : si le disque refuse, rien n'est publié.
Un fichier seul suit les mêmes étapes, au chiffrement comme au déchiffrement. Les droits
définitifs sont donnés après la publication, et synchronisés aussi.

| État | Ce que fait cryptfile |
|---|---|
| Non publiée | Erreur. La sortie temporaire est effacée |
| Publiée et synchronisée | Succès |
| Publiée, durabilité incertaine | Avertissement. La sortie et le fichier de départ sont gardés |
| Publication inconnue | Avertissement. Rien n'est supprimé, pas même l'élément temporaire |

Après une erreur de publication, cryptfile cherche où se trouve vraiment l'élément, par
son identité et non par son nom. Une durabilité incertaine n'est jamais annoncée comme
un succès et empêche la suppression automatique.

**Synchronisation impossible ou erreur du disque ?** Certains systèmes de fichiers ne
savent pas synchroniser un élément. Le résultat est alors publié, avec un avertissement.
Une vraie erreur de lecture ou d'écriture empêche la publication.

**Fichier protégé** : pour synchroniser un fichier que ses droits empêchent d'ouvrir,
cryptfile ajoute un seul droit, puis les remet tous à l'identique, même après une erreur.
Sous Windows, il retire l'attribut « lecture seule ». Sous Unix, il ajoute la lecture au
propriétaire, jamais l'écriture ni un droit pour les autres. Les listes d'accès (ACL) ne
changent pas. Seuls les fichiers écrits par l'opération sont concernés.

### Selon le système

| Système | Contenu des fichiers | Noms et dossiers |
|---|---|---|
| Linux | `fsync` | `fsync` sur chaque dossier, comme le demande son manuel |
| macOS (non testé) | `F_FULLFSYNC` | Même appel. Un refus donne un avertissement |
| Windows | `FlushFileBuffers` | Même appel, accepté par NTFS. Microsoft ne documente pas de garantie pour un dossier |

Sous Windows, un succès signifie donc que le contenu est synchronisé et que le système a
accepté la demande pour les noms. Un disque réseau ou une clé USB peut la refuser :
cryptfile prévient alors à chaque fois.

**Aucune coupure de courant réelle n'a été essayée.** Un disque peut aussi annoncer une
écriture encore dans son propre cache. Gardez le fichier chiffré ou une sauvegarde
jusqu'à avoir vérifié le résultat.

## Cycle de vie du contenu en clair

| Étape | Où | Protection |
|---|---|---|
| Chiffrement d'un fichier ou d'un dossier | Mémoire et pipe du système | Aucune copie sur le disque, mémoire effacée |
| Déchiffrement | Mémoire, puis sortie temporaire | Rien n'est écrit avant d'avoir tout authentifié |
| Vérification avant suppression | Mémoire et pipe | Aucune écriture |
| Abandon ou arrêt brutal | Sortie temporaire | Voir ci-dessus |

En mémoire, cryptfile efface lui-même chaque bloc de 1 Mio dès qu'il a servi. Le
programme efface aussi toute mémoire rendue, y compris par gzip, tar et l'interface,
grâce à la crate `zeroizing-alloc` (`src/gui/main.rs`). `tests/content_wipe.rs` le
vérifie. Un projet qui utilise seulement la bibliothèque doit choisir lui-même cet
allocateur.

**Ne sont pas couverts** :

- la mémoire encore utilisée, la pile et les registres ;
- les tampons du système : cache des fichiers, pipes, fichier d'échange ;
- la veille prolongée et un rapport de plantage, qui copient la mémoire sur le disque ;
- l'effacement physique : un SSD ou un système de fichiers moderne peut garder
  l'ancien contenu malgré l'écrasement.

Le chiffrement du disque (BitLocker, LUKS, FileVault) répond à ces cas quand
l'ordinateur est éteint.

## Espace disque

Un petit fichier compressé peut donner un contenu énorme. Pendant un déchiffrement,
`src/pipeline/limits.rs` compte ce qui est écrit et relit l'espace libre tous les 4 Mio.

- **Réserve** : 1 % du disque, sans dépasser 64 Mio, reste libre. Au-delà,
  l'opération s'arrête, efface sa sortie et garde le fichier chiffré.
- **Avant de commencer** : la place est contrôlée si la taille finale est connue, donc
  sans compression et pour un seul fichier.
- **Dossiers** : la taille de chaque élément est contrôlée avant de l'écrire, trous
  compris, plus 4 Kio. Les informations d'un élément sont limitées à 8 Mio, car la crate
  `tar` les garde en mémoire.
- **Taille maximale** : `RestoreLimits::max_bytes` existe dans la bibliothèque.
  L'interface n'en fixe pas.

Un autre programme peut remplir le disque entre deux contrôles : l'écriture échoue alors
comme toute autre erreur. Au chiffrement, il n'y a pas de réserve : la sortie est à peu
près aussi grande que l'entrée, et un disque plein donne une erreur ordinaire.

## Opération et fenêtre

Le thread de travail envoie le résultat de chaque élément dès qu'il est connu, puis un
message de fin (`src/gui/worker/state.rs`).

- **Arrêt inattendu** : si le thread disparaît sans ce message, l'interface se libère,
  efface les mots de passe, garde les éléments non terminés et n'annonce jamais un
  succès. Cela suppose que Rust déroule la pile après une panique, son comportement par
  défaut : n'ajoutez pas `panic = "abort"`.
- **Fermeture de la fenêtre** : elle demande une annulation, puis attend la vraie fin.
  Si un échec doit être lu, la fenêtre reste ouverte. Un calcul Argon2id ou une
  suppression commencée ne s'interrompt pas : l'attente peut durer.

## Vérification avant suppression

Avant de supprimer l'original ou le fichier chiffré, `src/pipeline/verify.rs` les
compare. Il exige les réglages Argon2id, options et commentaire choisis au
chiffrement, puis le même contenu, par empreinte BLAKE3. Un dossier doit avoir
exactement les mêmes éléments, sans lien ni doublon, et ne contenir aucun keyfile.

Le résultat, `Verified`, garde ces fichiers ouverts et ne permet de supprimer qu'eux.

**Sous Windows**, chaque fichier est ouvert en refusant aux autres programmes de
l'écrire, le renommer ou le supprimer (`src/util/locked_file.rs`), et l'écrasement
passe par ce même fichier ouvert. Le système ne retire un fichier que par son nom, une
fois le verrou rendu : le fichier vidé est donc renommé au hasard, et son identité
(lue par `winapi-util`, sans `unsafe` ici) recontrôlée juste avant.

**Sous Linux et macOS**, il n'y a pas de verrou obligatoire. La suppression
automatique y est désactivée, comme sur un disque réseau (voir
[modele-de-menace.md](modele-de-menace.md)).

Cela ajoute un calcul Argon2id et une lecture complète. La relecture peut venir du
cache du système : un défaut physique du disque peut échapper au contrôle.

### Bilan d'une suppression

Tout est contrôlé avant la première suppression, puis chaque fichier l'est de nouveau
juste avant la sienne. Si la suppression s'arrête en chemin, `PartialDeletion` liste les
fichiers supprimés, gardés, et celui dont l'écrasement avait commencé. L'écran en nomme
20 par liste, mais les compte tous. Ce n'est jamais présenté comme un succès.
