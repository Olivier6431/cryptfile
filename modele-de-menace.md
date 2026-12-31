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
| Fait ouvrir un fichier piégé | Tailles bornées, Argon2id limité à 1 Gio sans accord explicite, erreurs sans plantage |
| Lit l'espace libre du disque ou le fichier d'échange | Clés effacées et verrouillées en mémoire, au mieux |

Un attaquant qui possède le fichier peut tester des mots de passe sans limite de
nombre. **La résistance réelle dépend donc surtout du mot de passe.**

## Attaquants hors de portée

- **Ordinateur infecté pendant l'utilisation** : il voit le mot de passe et les
  fichiers en clair.
- **Accès à la mémoire, au fichier de veille prolongée ou aux registres** pendant
  une opération.
- **Contrainte exercée sur l'utilisateur** : le déni plausible rend le fichier semblable
  à des octets aléatoires, mais ne fournit pas de faux contenu à révéler.
- **Récupération d'anciennes données sur un SSD** : seul le chiffrement du disque
  y répond.
- **Remplacement par un ancien fichier valide** : cryptfile ne sait pas qu'il
  existait une version plus récente.
- **Dépendance compromise** : `cargo audit` ne trouve que les failles déjà connues.

## Informations visibles

Sans déni plausible, chacun peut lire dans l'en-tête l'usage de cryptfile, les
options, les réglages Argon2id et le commentaire. La taille du contenu est visible
à peu de chose près, sauf si elle est masquée. Avec la compression, la taille révèle aussi à
quel point le contenu se compresse.

## Comportement en cas d'erreur

- Rien n'est déchiffré ni écrit avant la vérification du MAC global de tout le
  fichier. Il est revérifié pendant le déchiffrement.
- Une sortie existante n'est jamais remplacée sans demande explicite.
- Avec la suppression de l'original, il est gardé si le fichier chiffré ne la restitue pas.
- Une annulation suit le même chemin qu'une erreur : la sortie incomplète est
  supprimée et l'original gardé. Une suppression commencée va jusqu'au bout.
- Un élément illisible dans un dossier provoque une erreur : il n'est pas ignoré.

## Risques connus et acceptés

| Risque | Raison ou suite prévue |
|---|---|
| Aucun audit indépendant | Nécessaire avant de protéger des données sensibles |
| Sortie en clair incomplète après un arrêt brutal | Le programme ne peut plus la supprimer lui-même |
| `reed-solomon` sans nouvelle version depuis 2018 | Il ne traite aucun secret, et l'AEAD contrôle son résultat. Le remplacer demande de garder le même encodage |
| Un fichier piégé peut encore demander 1 Gio et quelques secondes de calcul | C'est le coût du mode paranoïaque et du déni plausible |
| L'utilisateur peut baisser les réglages Argon2id | Choix explicite, jamais fait par défaut |
| Dépendances Linux de l'interface sans mainteneur (`zvariant`, `zbus_names`) | Imposées par `eframe`, sans faille connue au 31 décembre 2026 |
| Fuzzing partiel | Le déni plausible, les fichiers de plusieurs blocs et les liens symboliques hors Windows ne sont pas couverts (voir `technologie.md`) |
