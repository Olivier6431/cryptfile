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
- [Licence](#licence)

## Fonctionnalités

- **Chiffrement authentifié** : XChaCha20-Poly1305. Toute modification du
  fichier chiffré est détectée au déchiffrement.
- **Mot de passe renforcé** : Argon2id, coûteux à attaquer par force brute.
- **Mode paranoïaque** : AES-256-GCM puis XChaCha20-Poly1305, avec un Argon2id
  plus lourd.
- **Fichiers-clés** : un ou plusieurs fichiers exigés en plus du mot de passe.
- **Dossiers** : regroupés dans un seul fichier chiffré, qui masque les noms et
  l'arborescence.
- **Reed-Solomon** : répare de petites corruptions du fichier chiffré.
- **Compression** gzip et **masquage de la taille** (Padmé).
- **Déni plausible** : rien dans le contenu de la sortie n'indique cryptfile, avec des
  [limites importantes](deni-plausible.md).
- **Vérification** : contrôle un fichier chiffré sans rien écrire.
- **Suppression** des fichiers avec écrasement préalable.

## Installation

cryptfile fonctionne sous **Windows et Linux**. macOS n'est pas pris en charge.

Téléchargez cryptfile dans les
[versions publiées](https://github.com/Olivier6431/cryptfile/releases) :

| Système | Fichier | Ensuite |
|---|---|---|
| Windows, sans installer | `…-windows-x64-portable.exe` | Double-cliquez dessus |
| Windows, avec installation | `…-windows-x64-setup.exe` | Il ajoute cryptfile au menu Démarrer |
| Linux, sans installer | `…-linux-x64-portable.tar.gz` | Décompressez, puis lancez `cryptfile` |

Les versions portables fonctionnent aussi depuis une clé USB. Rien n'est signé : Windows
peut donc afficher un avertissement. Désinstaller cryptfile ne touche jamais à vos fichiers.
Les systèmes acceptés sont dans [distribution.md](distribution.md#limites).

Pour compiler et ouvrir cryptfile directement, avec [Rust](https://rustup.rs) 1.95 ou plus
récent : `cargo run --release`.

## Utilisation

1. Choisissez un ou plusieurs fichiers ou dossiers, avec les boutons ou en les
   glissant dans la fenêtre. Les fichiers déjà chiffrés sont reconnus.
2. Saisissez le mot de passe. cryptfile peut en proposer un.
3. Vérifiez le nom du résultat, affiché au-dessus du bouton, puis cliquez.

Le bouton principal reste en bas de la fenêtre, même avec les options avancées ouvertes.
Les boutons et les options sont aussi accessibles au clavier, avec la touche Tab.

| Action | Résultat, à côté de l'original |
|---|---|
| Chiffrer `rapport.pdf` | `rapport.pdf.crypt` |
| Chiffrer le dossier `photos` | `photos.crypt`, un seul fichier |
| Déchiffrer `rapport.pdf.crypt` | `rapport.pdf` |
| Déchiffrer un dossier | Chaque fichier `.crypt` du dossier, sur place |
| Vérifier un fichier ou un dossier | Aucun fichier créé, seulement un bilan |
| Choisir plusieurs éléments | Un résultat pour chacun, avec le même mot de passe |

Si un élément échoue, les autres sont quand même traités. cryptfile indique lequel et
le garde dans la liste, pour réessayer.

> ⚠️ **Mot de passe ou fichier-clé perdu = données perdues.** Il n'existe aucun
> moyen de récupération.
>
> Un fichier existant n'est jamais remplacé : le résultat prend un autre nom, comme
> `rapport (1).pdf`. Si vous traitez un dossier fichier par fichier, cryptfile
> s'arrête avant de commencer.

**Annuler** arrête l'opération en cours. Le résultat incomplet est effacé, ce qui peut
prendre un moment s'il est gros. Les originaux sont gardés, et les fichiers déjà traités
le restent. Un fichier dont la suppression a commencé est supprimé jusqu'au bout.
**Fermer la fenêtre** fait de même : elle se ferme une fois l'opération arrêtée, ou reste
ouverte s'il y a un problème à lire.

**Vérifier** relit un fichier chiffré en entier, avec son mot de passe, sans rien écrire
ni modifier. Dans un dossier, chaque fichier `.crypt` est contrôlé. Le bilan est :

- **Intact** : tout se déchiffre.
- **Abîmé, mais réparable** : tout se déchiffre encore. Déchiffrez-le sans attendre, puis
  chiffrez-le à nouveau sur un autre support.
- **Illisible** : trop abîmé, ou modifié. Utilisez une sauvegarde.
- **Vérification impossible** : mauvais mot de passe, fichier inaccessible, modifié pendant
  la lecture ou créé dans un format plus récent, par exemple. Cela ne dit pas s'il est
  abîmé.

C'est utile de temps en temps pour vos sauvegardes, mais ne les remplace pas.

**Supprimer** écrase chaque fichier une fois avec des données aléatoires, le
renomme, puis le supprime, même s'il est en lecture seule. Pour un dossier, les
sous-dossiers et le dossier lui-même disparaissent aussi. Un fichier bloqué n'arrête
pas les autres. Un lien, ou un fichier qui a plusieurs noms (lien physique), est
refusé : l'écraser détruirait aussi un autre fichier.

C'est irréversible, et peu efficace sur SSD : voir les
[limites connues](#limites-connues).

## Options

Au chiffrement, elles sont dans **Options avancées**. Aucune n'est nécessaire.

| Option | Effet |
|---|---|
| Un résultat par fichier | Dossier : les noms et l'arborescence restent visibles |
| Réduire la taille | Compression gzip |
| Résister aux petits dégâts | Reed-Solomon : répare de petites corruptions (environ +6 %), mais bien plus lent |
| Protection maximale | Mode paranoïaque : double chiffrement et Argon2id renforcé |
| Cacher la taille exacte | Arrondit la taille du fichier |
| Rendre méconnaissable | Déni plausible : le contenu ressemble à des octets aléatoires |
| Fichier-clé | Fichier exigé en plus du mot de passe |

### Supprimer automatiquement (Windows seulement)

**Supprimer les originaux** relit le fichier chiffré et compare tout son contenu.
**Supprimer les fichiers chiffrés** fait de même avec les fichiers déchiffrés.

- Pendant ce temps, les autres programmes peuvent lire vos fichiers, mais pas les
  modifier. Un fichier ouvert dans un autre logiciel peut donc bloquer la
  suppression : fermez-le, puis recommencez.
- Seuls les fichiers comparés sont supprimés. Un fichier ajouté entre-temps est
  gardé, avec son dossier, et cryptfile vous prévient.
- Au moindre doute avant la suppression, tout est gardé. Si elle s'arrête en chemin,
  cryptfile liste ce qui est supprimé et ce qui est gardé.
- L'option est refusée sur un disque réseau, pour un lien et pour un dossier qui en
  contient.
- Elle n'existe pas sous Linux, qui ne sait pas empêcher un autre programme
  d'écrire. Vérifiez le résultat, puis utilisez **Supprimer**.

Toute suppression demande une confirmation et ne remplace pas une sauvegarde.

### Fichier-clé

**Créer un fichier-clé** enregistre 32 octets aléatoires dans le dossier choisi, sur
une clé USB par exemple. **Faites-en une copie** : sans lui, le fichier chiffré est
irrécupérable, même avec le mot de passe. Vous pouvez aussi choisir un fichier
existant, s'il ne change jamais.

Avec plusieurs fichiers-clés, l'ordre ne compte pas, sauf si vous cochez **Exiger le même
ordre au déchiffrement**. Notez alors cet ordre : sans lui, le fichier ne s'ouvre plus.

Au déchiffrement, cryptfile vous le demande s'il est nécessaire.

### Fichier réparé

Si un fichier chiffré était abîmé mais réparable, cryptfile vous prévient après le
déchiffrement : son contenu est intact, mais le support s'use peut-être. Copiez vos
fichiers ailleurs et chiffrez-les à nouveau. Sans l'option « Résister aux petits
dégâts », seul l'en-tête est réparable.

### Résultat complet, mais enregistrement non confirmé

Le résultat est là, mais le système n'a pas confirmé qu'il est bien écrit sur le disque.
Une coupure de courant pourrait encore l'abîmer. cryptfile garde le fichier de départ,
même si vous aviez demandé sa suppression. Vérifiez le résultat avant de le supprimer.
Cela peut arriver sur une clé USB ou un disque réseau.

### Fichier trop coûteux à ouvrir

Un fichier piégé peut demander énormément de mémoire pour bloquer l'ordinateur.
cryptfile refuse donc ceux qui demandent plus que ses propres réglages. S'il s'agit
d'un de vos anciens fichiers, cochez la case qui apparaît pour l'ouvrir quand même. Cet
accord vaut une seule fois, pour les fichiers et les ressources affichés.

De même, le déchiffrement s'arrête avant de remplir le disque. Le résultat incomplet est
effacé et le fichier chiffré gardé : libérez de la place, puis recommencez.

### L'opération s'est arrêtée de manière inattendue

Vérifiez vos fichiers avant de recommencer : le dernier élément peut être incomplet. Les
éléments déjà réussis sont indiqués.

Si cryptfile signale une opération interrompue, des éléments `.cryptfile-….tmp` sont
restés à côté de vos fichiers, peut-être en clair. Il ne les supprime pas lui-même : une
autre fenêtre les utilise peut-être. Sinon, glissez-les dans cryptfile et choisissez
**Supprimer**.

### Rendre méconnaissable

`rapport.pdf` devient `rapport.pdf.bin`. Donnez-lui ensuite un nom neutre. Comme
rien ne le distingue, choisissez vous-même **Déchiffrer** pour le rouvrir, et
indiquez le fichier-clé s'il y en a un. Si vous l'avez renommé, le résultat peut
porter l'extension `.dec` : remettez celle d'origine.

Pour rester discret :

- n'ajoutez pas « Résister aux petits dégâts » : la taille du fichier peut le trahir ;
- pour un dossier, cochez aussi « Réduire la taille », pour la même raison.

cryptfile vous prévient dans ces deux cas. Ce mode ne protège pas si l'on vous force à
donner le mot de passe, et un fichier incompréhensible peut intriguer. Lisez
[deni-plausible.md](deni-plausible.md) avant de compter dessus.

## Sécurité

Les algorithmes et leurs réglages sont décrits dans [technologie.md](technologie.md), les
versions du format dans [format.md](format.md), les garanties de **Vérifier** dans
[verification.md](verification.md), la protection de vos fichiers contre les pertes dans
[protection-des-fichiers.md](protection-des-fichiers.md), et les attaques prises en
compte dans [modele-de-menace.md](modele-de-menace.md).

Vous avez trouvé une faille ? Signalez-la en privé, comme indiqué dans
[SECURITY.md](SECURITY.md).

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
- Rangez les fichiers-clés ailleurs que les fichiers chiffrés, avec une sauvegarde.
- Utilisez **Vérifier** avant de supprimer un original.
- Activez le chiffrement du disque (BitLocker, LUKS).

## Limites connues

- **Anciens fichiers en déni plausible** : ceux créés avant la correction de
  l'enveloppe s'ouvrent toujours, mais un attaquant peut y tester des mots de passe
  sans le fichier-clé et à moindre coût. Déchiffrez-les puis chiffrez-les à nouveau.
- **Le déni plausible ne cache pas la taille** : elle indique celle du contenu et, avec
  certains réglages, peut trahir cryptfile. Voir [deni-plausible.md](deni-plausible.md).
- **Le déni plausible est lent** : il utilise toujours 1 Gio de mémoire. Avec moins, seuls
  les anciens fichiers de ce type s'ouvrent (256 Mio).
- **Le déni plausible est fragile** : si les 56 premiers octets sont abîmés, le
  fichier est irrécupérable.
- **Suppression non garantie sur SSD** : le disque peut conserver d'anciennes
  copies des données. Seul le chiffrement du disque protège vraiment.
- **Suppression automatique** : sont perdus les droits d'accès, et les données
  annexes que Windows attache parfois à un fichier (flux NTFS), car elles ne sont
  pas chiffrées. Un programme qui modifie un fichier par la mémoire, sans le garder
  ouvert, peut échapper au verrou.
- **Arrêt brutal pendant une suppression** : le fichier en cours peut être détruit en
  partie. Avec la suppression automatique, l'autre version est déjà vérifiée.
- **Arrêt brutal** : si cryptfile est arrêté de force pendant le déchiffrement d'un
  dossier, un élément `.cryptfile-….tmp` en clair peut rester. cryptfile le signale
  ensuite, sans l'effacer. Un simple fichier disparaît avec le programme, sauf sur une
  clé USB en FAT ou exFAT, ou après une coupure de courant.
- **Coupure de courant** : un résultat annoncé comme réussi a été enregistré selon ce que
  le système permet. Aucun programme ne peut garantir le comportement du disque.
- **Déchiffrement en deux lectures** : le fichier est entièrement vérifié, puis
  déchiffré. C'est plus sûr, mais plus long sur les gros fichiers.
- **Veille prolongée** : elle copie la mémoire sur le disque, clés comprises.
  Évitez-la pendant une opération, ou activez le chiffrement du disque.

## Développement

L'organisation du code est décrite dans [technologie.md](technologie.md).

```sh
cargo fmt --check                                          # mise en forme
cargo clippy --all-targets --all-features -- -D warnings   # analyse du code
cargo test                                                 # tests
cargo audit                                                # failles des dépendances
```

`cargo audit` s'installe avec `cargo install --locked cargo-audit`.

À chaque envoi, GitHub lance Clippy et les tests sous Windows et Linux, et contrôle la mise
en forme. `cargo audit` est lancé chaque lundi et quand les dépendances changent
(`.github/workflows/`).

## Licence

cryptfile est un logiciel libre, distribué sous licence
[GPL](LICENSE) version 3 ou, à votre choix, toute version ultérieure
(`GPL-3.0-or-later`), sans aucune garantie. Vous pouvez l'utiliser, l'étudier, le
modifier et le partager. Si vous distribuez une version modifiée, son code doit être
fourni sous la même licence.
