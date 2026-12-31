# Politique de sécurité

cryptfile est en développement et n'a pas reçu d'audit de sécurité externe. Les
signalements sont donc précieux.

## Signaler une faille

**N'ouvrez pas de ticket public** : la faille serait visible avant d'être corrigée.

Utilisez le [signalement privé](https://github.com/Olivier6431/cryptfile/security/advisories/new)
de GitHub (onglet **Security**, puis **Report a vulnerability**). Un compte GitHub
est nécessaire.

Indiquez si possible :

- la version ou le commit concerné, et le système utilisé ;
- les étapes pour reproduire le problème ;
- ce qu'un attaquant peut obtenir ;
- un fichier d'exemple, créé avec un mot de passe et un contenu de test.

> ⚠️ N'envoyez jamais un vrai mot de passe, un vrai fichier-clé ni un fichier
> personnel, même chiffré.

## Versions corrigées

Seule la dernière version de la branche `master` reçoit des corrections.

## Ce qui est concerné

- Lire ou modifier un fichier chiffré sans le mot de passe ou le fichier-clé.
- Faire accepter un fichier modifié ou tronqué.
- Écrire hors du dossier de sortie, bloquer ou faire planter cryptfile avec un
  fichier piégé.
- Perdre un original alors que le fichier chiffré ne le restitue pas.
- Laisser fuir un secret dans un message, un fichier ou la mémoire.

Les attaques hors de portée et les risques déjà acceptés sont décrits dans
[modele-de-menace.md](modele-de-menace.md) et dans les
[limites connues](README.md#limites-connues). En cas de doute, signalez quand même.

## Après le signalement

Le projet est maintenu par une seule personne : aucun délai de réponse n'est garanti
et aucune récompense n'est prévue. Merci de ne rien publier avant la correction.
