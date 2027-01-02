# Modèle de menace de cryptfile

Ce document dit contre qui cryptfile protège, contre qui il ne protège pas, et
pourquoi. Les algorithmes sont décrits dans [technologie.md](technologie.md).

> Ce modèle a été écrit par les auteurs du projet. Il n'a pas été relu par un
> expert indépendant.

## Ce qu'on protège

1. Le contenu des fichiers chiffrés.
2. Leur intégrité : une modification doit être détectée.
3. Les originaux : ils ne doivent pas être perdus par erreur.

Le secret repose sur le mot de passe et les keyfiles. Le code et le format sont
supposés connus de l'attaquant (principe de Kerckhoffs).

## Attaquants pris en compte

| Attaquant | Protection |
|---|---|
| Vole ou copie un fichier chiffré | Chiffrement authentifié, clé dérivée par Argon2id |
| Essaie des mots de passe hors ligne | Coût d'Argon2id, sel propre à chaque fichier |
| Connaît le mot de passe, pas le keyfile | La clé dépend aussi des keyfiles |
| Modifie, tronque ou réordonne un fichier | Tag par bloc, numéro de bloc authentifié, MAC global |
| Fait ouvrir un fichier piégé | Tailles bornées, Argon2id limité sans accord explicite à 1 Gio, et à 8 Gio en mémoire × passes, même dans une enveloppe de déni plausible, erreurs sans plantage |
| Fait ouvrir un fichier qui remplirait le disque | Espace libre contrôlé pendant l'écriture, sortie incomplète effacée |
| Remplace un fichier après l'accord donné pour son coût | L'accord porte sur le sel et les réglages affichés, pour un seul lancement |
| Lit l'espace libre du disque ou le fichier d'échange | Clés effacées et verrouillées en mémoire, contenu effacé de la mémoire rendue, sorties abandonnées écrasées, au mieux |

Un attaquant qui possède le fichier peut tester des mots de passe sans limite de
nombre. **La résistance réelle dépend donc surtout du mot de passe.**

## Attaquants hors de portée

- **Ordinateur infecté pendant l'utilisation** : il voit le mot de passe et les
  fichiers en clair.
- **Accès à la mémoire, au fichier de veille prolongée ou aux registres** pendant
  une opération.
- **Contrainte exercée sur l'utilisateur** : le déni plausible retire tout indice du contenu
  du fichier, mais ne fournit pas de faux contenu à révéler.
- **Soupçon sur un fichier en déni plausible** : sa présence, sa taille, son nom et les traces
  du système peuvent le trahir. Voir [deni-plausible.md](deni-plausible.md).
- **Récupération d'anciennes données sur un SSD** : seul le chiffrement du disque
  y répond.
- **Remplacement par un ancien fichier valide** : cryptfile ne sait pas qu'il
  existait une version plus récente.
- **Dépendance compromise** : `cargo audit` ne trouve que les failles déjà connues.

## Informations visibles

Sans déni plausible, chacun peut lire dans l'en-tête l'usage de cryptfile, les
options, les réglages Argon2id et le commentaire. La taille du contenu est visible
à peu de chose près, sauf si elle est masquée, ce que le déni plausible ne permet pas.
Dans ce mode, certains réglages donnent même une taille qui peut trahir cryptfile. Avec
la compression, la taille révèle aussi à quel point le contenu se compresse.

## Comportement en cas d'erreur

- Rien n'est déchiffré ni écrit avant la vérification du MAC global de tout le
  fichier. Il est revérifié pendant le déchiffrement.
- Une sortie existante n'est jamais remplacée sans demande explicite.
- Une suppression automatique ne touche que des fichiers entièrement comparés et
  toujours verrouillés. Sinon, tout est gardé (voir ci-dessous).
- Une annulation suit le même chemin qu'une erreur : la sortie incomplète est
  écrasée si elle est en clair, puis supprimée, et l'original gardé. Une suppression
  commencée va jusqu'au bout.
- Fermer la fenêtre pendant une opération revient à l'annuler, puis à attendre sa fin.
- Un arrêt inattendu ou une suppression partielle n'est jamais annoncé comme un succès.
- Un résultat n'est annoncé comme réussi que si le système confirme son enregistrement.
  Sinon, il est gardé avec le fichier de départ, et l'utilisateur est prévenu.
- Un élément illisible dans un dossier provoque une erreur : il n'est pas ignoré.

## Vérification d'un fichier chiffré

**Vérifier** suit les étapes du déchiffrement, avec les mêmes limites contre un fichier
piégé, mais n'écrit rien : le contenu en clair ne passe que par la mémoire.

- « Intact » veut dire que tout le fichier s'est déchiffré à cet instant. Cela ne prouve
  pas que c'est la dernière version, ni que le disque restera fiable. Le système peut
  aussi répondre depuis son cache, sans relire le disque.
- Un mot de passe refusé n'est jamais présenté comme un fichier abîmé, ni l'inverse.
  Quand les deux sont possibles (déni plausible), le message le dit.
- Une panne de lecture, un format inconnu ou un fichier modifié pendant le contrôle n'est
  pas présenté comme un fichier illisible.
- Le système peut écrire de lui-même, par exemple la date de dernier accès. Voir
  [verification.md](verification.md#écritures-sur-le-disque).
- Les messages d'erreur ne citent ni le contenu, ni les noms de fichiers d'une archive.

## Perte de données pendant une suppression automatique

Un fichier peut changer entre son contrôle et sa destruction. Cela arrive sans
attaquant : un document enregistré, une synchronisation, un antivirus.

| Événement | Windows | Linux |
|---|---|---|
| Fichier modifié ou remplacé après sa lecture | Bloqué par le verrou | Suppression désactivée |
| Fichier ajouté au dossier | Gardé, avec son dossier | Suppression désactivée |
| Fichier chiffré remplacé ou supprimé | Bloqué par le verrou | Suppression désactivée |
| Lien ou fichier à plusieurs noms | Refusé | Refusé, aussi par **Supprimer** |
| Disque réseau | Refusé | Suppression désactivée |

Un contrôle ponctuel ne supprime jamais entièrement ce type de course. Restent
possibles, même sous Windows :

- un second nom (lien physique) créé juste avant l'écrasement, qui perdrait son
  contenu ;
- un fichier placé sous le nom aléatoire, entre le dernier contrôle et la suppression ;
- une écriture par une projection en mémoire déjà ouverte, un pilote ou un
  administrateur ;
- un système de fichiers qui ne respecte pas les verrous de Windows.

Les deux premiers demandent un programme hostile, qui a déjà le droit d'écrire dans le
dossier. **Supprimer**, demandé explicitement, détruit la version présente à cet
instant : sous Linux, une modification simultanée est perdue avec elle.

## Risques connus et acceptés

| Risque | Raison ou suite prévue |
|---|---|
| Aucun audit indépendant | Nécessaire avant de protéger des données sensibles |
| Restes en clair après un arrêt brutal | Un fichier est effacé par le système, sauf sur FAT ou exFAT. Un dossier en cours d'extraction reste : cryptfile le signale plus tard, sans y toucher. Sous Windows, une coupure de courant peut aussi laisser un fichier |
| Résultat perdu après une coupure de courant, malgré la synchronisation | Le disque peut mentir sur son cache, et Windows ne documente pas de garantie sur les noms des fichiers. Voir [protection-des-fichiers.md](protection-des-fichiers.md#durabilité-dune-sortie) |
| Contenu en clair dans le fichier d'échange, la veille prolongée ou un rapport de plantage | Seules les clés sont verrouillées en mémoire. Le chiffrement du disque y répond |
| Un reste en clair après une publication dans un état inconnu | Il est gardé, car il est peut-être le seul résultat. Son emplacement est affiché, et sous Linux il reste privé |
| Un programme du même utilisateur peut lire un dossier en cours d'extraction | Il peut déjà lire le résultat final |
| Fermeture de session ou arrêt de Windows pendant une opération | Traités comme un arrêt brutal : la fenêtre n'a pas toujours le temps d'attendre |
| Autre programme qui remplit le disque entre deux contrôles | L'écriture échoue et la sortie est effacée, mais le disque peut être plein un instant |
| `reed-solomon` sans nouvelle version depuis 2018 | Il ne traite aucun secret, et l'AEAD contrôle son résultat. Le remplacer demande de garder le même encodage |
| Un fichier piégé peut encore demander 1 Gio et quelques secondes de calcul | C'est le coût du mode paranoïaque et du déni plausible |
| Plusieurs fenêtres ouvertes additionnent leur mémoire | Chacune reste limitée à 1 Gio sans accord explicite. Une même fenêtre ne lance qu'une opération à la fois |
| Annuler n'arrête pas un calcul Argon2id en cours | La crate `argon2` ne le permet pas. Le calcul reste borné, mais peut être long pour un fichier très coûteux accepté |
| Linux peut arrêter le programme si la mémoire manque vraiment | Le système accepte la demande avant de manquer de mémoire. La sortie n'est pas encore créée à ce moment |
| L'utilisateur peut baisser les réglages Argon2id | Choix explicite, jamais fait par défaut |
| Dépendances Linux de l'interface sans mainteneur (`zvariant`, `zvariant_derive`, `zbus_names`) | Imposées par `eframe`, sans faille connue au 1er janvier 2027 |
| Taille reconnaissable en déni plausible, avec Reed-Solomon ou un dossier non compressé | Le format 2 ne permet pas de l'éviter. L'interface prévient. Le format 3 proposé attend une validation externe (voir [deni-plausible.md](deni-plausible.md)) |
| Programme remplacé par une copie piégée, sur une clé USB par exemple | Les paquets ne sont pas signés. Une empreinte SHA-256 n'aide que si elle vient d'une autre source (voir [distribution.md](distribution.md#limites)) |
| Fuzzing partiel | Le déni plausible, les fichiers de plusieurs blocs et les liens symboliques hors Windows ne sont pas couverts (voir `technologie.md`) |
