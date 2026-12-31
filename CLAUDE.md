# CLAUDE.md

- Usage et limites connues : @README.md
- Algorithmes, dépendances, format et organisation du code : `technologie.md`, à
  lire avant de toucher à `src/crypto`, `src/format` ou `src/pipeline`.
- Attaques prises en compte ou non : `modele-de-menace.md`, à relire et mettre à
  jour avant toute modification cryptographique.

Mets à jour le document concerné dans le même changement que le code. Commentaires,
messages et documentation en français ; identifiants en anglais.

## 300 lignes maximum par fichier

- S'applique au code et à la documentation, **tests compris**. Exclus :
  `Cargo.lock` et les fichiers générés.
- Découpe par responsabilité, jamais en morceaux arbitraires (`part1.rs`). Les
  tests peuvent aller dans un sous-module (`decrypt/tests.rs`).
- Ne compacte pas le code et ne supprime pas de tests pour tenir la limite.
- Un découpage ne change pas le comportement : fais-le à part des autres
  changements.

## Objectif : protéger ses propres fichiers

Logiciel uniquement graphique : ne recrée pas de ligne de commande sans demande
explicite.

La priorité est un chiffrement par mot de passe solide, pour les fichiers de
l'utilisateur. Renforce l'existant avant d'ajouter des fonctions : vecteurs de
test officiels, modèle de menace, cas d'erreur.

N'empile pas les technologies : une brique bien maîtrisée vaut mieux que
plusieurs. Tout nouvel algorithme doit répondre à un besoin démontré.

### Plus tard, peut-être : partage par clé publique

Ne commence pas ce travail sans demande explicite de l'utilisateur. Il faut aussi
qu'une bibliothèque Rust hybride (X25519 + ML-KEM-768) ait été auditée de façon
indépendante et que son format soit stabilisé. Au 31 décembre 2026, `ml-kem` et
`x-wing` ne sont pas audités, et `age` utilise `ml-kem`.

- Hybride obligatoire, jamais ML-KEM seul (position de l'ANSSI et du BSI).
- Ne présente pas le projet comme post-quantique.

## Règles de sécurité

- Pas de cryptographie maison : utilise des bibliothèques maintenues.
- Les fichiers v2 restent déchiffrables. Tout changement de format incrémente la
  version ; le déni plausible n'en a pas de lisible, donc essaie aussi l'ancien format.
  Ne régénère pas `tests/fixtures/`, ajoutes-y un fichier par nouveau format.
- Aléa : `OsRng`. Ne réutilise jamais un couple clé/nonce.
- Secrets dans `Secret` ou `Zeroizing`, jamais dans un log ou une erreur.
- Compare tags et hachages avec `subtle`.
- Tout fichier lu est hostile : borne les tailles avant d'allouer, pas de `unwrap`
  sur des données lues.
- Ne supprime une source qu'une fois la sortie complète et synchronisée.
- N'affaiblis pas les réglages Argon2id par défaut.
- Chaque correction de sécurité vient avec un test qui échoue sans elle.

## Référentiels de sécurité et normes cryptographiques

Le projet doit respecter les standards cryptographiques reconnus,
les recommandations institutionnelles et les bonnes pratiques
de sécurité logicielle.

### Sources normatives et techniques

Utiliser en priorité les publications officielles suivantes :

- NIST (National Institute of Standards and Technology)
  https://csrc.nist.gov/

- ANSSI (Agence nationale de la sécurité des systèmes d'information)
  https://cyber.gouv.fr/

- IETF (Internet Engineering Task Force)
  https://www.rfc-editor.org/

- ENISA (European Union Agency for Cybersecurity)
  https://www.enisa.europa.eu/

- OWASP (Open Worldwide Application Security Project)
  https://owasp.org/

- RustCrypto
  https://github.com/RustCrypto

- RustSec
  https://rustsec.org/

### Experts et publications scientifiques

S'appuyer sur les travaux, publications et recherches des experts
suivants pour approfondir les choix techniques et cryptographiques :

- Jean-Philippe Aumasson : cryptographie moderne et appliquée.
- David Wong : cryptographie appliquée et sécurité des protocoles.
- Daniel J. Bernstein : primitives cryptographiques et performances.
- Thomas Pornin : implémentations sécurisées et temps constant.
- Dan Boneh : fondements théoriques de la cryptographie.
- Matthew Green : analyse des vulnérabilités cryptographiques.
- Bruce Schneier : architecture et conception de systèmes sécurisés.

Consulter également les publications scientifiques de l'IACR :
https://eprint.iacr.org/

Les publications scientifiques constituent des ressources techniques
et pédagogiques. Elles ne remplacent pas les standards applicables.

### Standards cryptographiques de référence

Consulter notamment les standards suivants selon les besoins du projet :

- FIPS 197 : AES.
- NIST SP 800-38D : AES-GCM.
- RFC 8439 : ChaCha20-Poly1305.
- RFC 9106 : Argon2.
- RFC 5869 : HKDF.
- FIPS 180-4 : fonctions de hachage SHA-2.
- FIPS 202 : SHA-3 et SHAKE.
- FIPS 203 : ML-KEM (cryptographie post-quantique).
- FIPS 204 : ML-DSA (signatures post-quantiques).
- FIPS 205 : SLH-DSA (signatures post-quantiques).
- NIST SP 800-57 : gestion des clés cryptographiques.
- NIST SP 800-90 : génération de nombres aléatoires.

Vérifier systématiquement la version, le statut et les éventuelles
révisions de chaque standard avant son utilisation.

### Règles cryptographiques impératives

- Ne jamais inventer un algorithme cryptographique propriétaire.
- Ne jamais réimplémenter une primitive cryptographique sans
  nécessité démontrée et validation indépendante.
- Privilégier les bibliothèques reconnues, maintenues et auditées.
- Utiliser un générateur aléatoire cryptographiquement sécurisé.
- Privilégier le chiffrement authentifié (AEAD).
- Garantir une gestion sécurisée des clés, sels et nonces.
- Respecter les exigences d'unicité des nonces propres à chaque
  algorithme.
- Ne jamais intégrer de clé secrète en dur dans le code.
- Ne jamais enregistrer de données sensibles dans les journaux.
- Effacer les secrets de la mémoire lorsque cela est possible.
- Prévenir les attaques temporelles et par canaux auxiliaires.
- Ne jamais utiliser de primitive cryptographique obsolète.
- Ne jamais sacrifier la sécurité au profit des performances.
- Ne jamais combiner des algorithmes sans justification
  cryptographique documentée.
- Ne jamais présenter un algorithme comme résistant aux attaques
  quantiques sans fondement scientifique reconnu.

### Validation des décisions cryptographiques

Avant toute modification cryptographique :

1. Identifier précisément le besoin de sécurité.
2. Établir ou actualiser le modèle de menace.
3. Consulter les standards officiels applicables.
4. Vérifier les publications scientifiques pertinentes.
5. Vérifier les vulnérabilités connues des dépendances.
6. Justifier et documenter les choix techniques.
7. Identifier les risques et les limites de l'implémentation.
8. Ajouter des tests utilisant des vecteurs de référence officiels.
9. Vérifier les cas limites et les comportements en cas d'erreur.
10. Soumettre les modifications sensibles à une revue de sécurité.

### Principes fondamentaux

Le projet doit respecter les principes suivants :

- Secure by Design : sécurité dès la conception.
- Secure by Default : sécurité activée par défaut.
- Defense in Depth : défense en profondeur.
- Least Privilege : principe du moindre privilège.
- Fail Secure : comportement sécurisé en cas d'échec.
- Kerckhoffs's Principle : la sécurité ne doit pas dépendre
  du secret de l'algorithme ou de son implémentation.
- Crypto Agility : capacité à remplacer les primitives
  cryptographiques sans compromettre la sécurité.

### Transparence et assurance de sécurité

Ne jamais inventer une référence scientifique, une norme,
un résultat de test ou un rapport d'audit.

En cas d'incertitude cryptographique, signaler explicitement
le problème plutôt que de proposer une solution approximative.

Ne jamais affirmer que le logiciel est inviolable, parfaitement
sécurisé, certifié ou audité sans preuve indépendante.

Toute décision cryptographique importante doit être traçable,
documentée, reproductible et vérifiable.

Un audit de sécurité indépendant doit être réalisé avant
toute mise en production destinée à protéger des données sensibles.

## Normes de développement Rust

- Écrire du code Rust idiomatique, sécurisé, maintenable et performant.
- Respecter les recommandations officielles Rust API Guidelines.
- Respecter le guide de style officiel Rust (Rust Style Guide).
- Éviter toute utilisation inutile de code `unsafe`.
- Éviter les allocations mémoire et les clonages inutiles.
- Privilégier une gestion explicite et robuste des erreurs.
- Éviter l'utilisation de `unwrap()` et `expect()` dans le code
  de production, sauf justification explicite.
- Documenter toutes les API publiques.
- Écrire des tests unitaires et d'intégration complets.
- Ne jamais ignorer ou désactiver les avertissements de Clippy
  sans justification.
- Respecter les principes de sécurité dès la conception
  (Secure by Design).

## Vérifications obligatoires

Avant de considérer une tâche comme terminée, exécuter
systématiquement les commandes suivantes :

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo audit
```

Corriger toutes les erreurs et tous les avertissements détectés
ou justifier explicitement les exceptions.

Ne jamais considérer une tâche comme terminée tant que les
vérifications obligatoires n'ont pas été validées.

Essayer cryptfile uniquement sur des fichiers jetables.
