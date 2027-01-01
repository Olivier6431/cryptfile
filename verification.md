# Vérifier un fichier chiffré

Ce document décrit ce que garantit **Vérifier**, ce qu'il écrit et le temps qu'il prend.
Le code est dans `src/pipeline/decrypt/check.rs`. Il partage celui du déchiffrement.

## Ce que couvre « Intact »

Le fichier est lu deux fois : la première lecture authentifie tout, la seconde déchiffre,
décompresse et parcourt l'archive en mémoire. « Intact » couvre :

- l'en-tête et tous les blocs, authentifiés deux fois (MAC global) ;
- le déchiffrement de chaque bloc et son tag AEAD ;
- la décompression jusqu'au bout, somme de contrôle gzip comprise ;
- la structure de l'archive, élément par élément, jusqu'à la fin des données.

Ne sont pas couverts :

- le remplissage qui masque la taille (Padmé) ;
- les noms ou liens que le système refuserait à l'extraction ;
- l'état du disque : la lecture peut venir du cache du système ;
- un fichier modifié pendant la lecture sans que sa taille ni sa date changent.

Seule une erreur du contenu donne « illisible ». Une erreur du système, un format inconnu,
un fichier modifié entre-temps, un mot de passe refusé ou une annulation n'y suffisent pas.

## Écritures sur le disque

**cryptfile ne crée, ne modifie et ne supprime aucun fichier pendant une vérification.** Le
contenu déchiffré reste en mémoire, un bloc de 1 Mio à la fois. Mesuré sous Windows :
0 octet écrit par la vérification seule, sur 2,5 Go lus.

Cela ne couvre pas ce que le système écrit de lui-même :

- **Date de dernier accès** : Windows peut la mettre à jour sur le fichier vérifié. Son
  contenu et sa date de modification ne changent pas.
- **Fichier d'échange et veille prolongée** : ils peuvent contenir un bloc en clair. Le
  chiffrement du disque y répond.
- **Traces d'utilisation** : Windows note qu'un programme a été lancé (Prefetch), et peut
  garder le nom des fichiers choisis récemment.

Un gestionnaire de tâches peut afficher quelques Kio « écrits » par la fenêtre : ce compteur
comprend les échanges avec d'autres programmes, comme un lecteur d'écran.

## Durée

Mesures indicatives sur un portable (Core i9-13900H, SSD), version optimisée. Même fichier
de 256 Mio, mêmes réglages et même disque. Médiane de 3 essais, en secondes :

| Options | Vérifier | Déchiffrer |
|---|---|---|
| Aucune | 1,5 | 2,0 |
| Réduire la taille | 1,6 | 2,2 |
| Dossier de 4 096 fichiers | 1,6 | 9,4 |
| Résister aux petits dégâts | 31 | 32 |
| Protection maximale | 15 | 13 |
| Les deux dernières | 41 | 41 |

Pour 1,2 Go, Vérifier prend de 4 à 8 s sans option, mais d'environ 80 à 140 s avec
« Résister aux petits dégâts ». Les durées varient du simple au double selon la charge et la
température de l'ordinateur.

Où passe le temps :

1. **Reed-Solomon**, de loin : la crate `reed-solomon` contrôle environ 33 Mo par seconde,
   sur un seul cœur, et tout le fichier est contrôlé à chaque lecture.
2. **Argon2id** : une durée fixe, 0,7 à 2 s en mode standard, 5 à 16 s en mode maximal.
   C'est voulu : il ralentit aussi les attaques.
3. **XChaCha20-Poly1305** (environ 250 Mo/s), puis AES-256-GCM et BLAKE3, plus rapides.
4. **Le disque** : presque rien ici, davantage sur une clé USB ou un disque réseau.

Vérifier évite l'écriture et la synchronisation de la sortie : il est donc plus rapide,
sauf quand Reed-Solomon ou Argon2id prend presque tout le temps.

La double lecture, Argon2id et les contrôles sont des protections : ne les réduisez pas pour
gagner du temps.
