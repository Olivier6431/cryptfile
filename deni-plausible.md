# Déni plausible : « Rendre méconnaissable »

Ce document dit ce que ce mode cache, ce qu'il ne cache pas, et ce qu'il faudrait pour
aller plus loin. Le fonctionnement de l'enveloppe est dans
[technologie.md](technologie.md#enveloppe-du-déni-plausible), ses versions dans
[format.md](format.md).

> Ce mode n'a été relu par aucun expert indépendant. Les essais du projet n'ont trouvé
> aucune structure dans les octets : ce n'est pas une preuve qu'il n'y en a pas.

## Ce que ce mode vise

Rendre le fichier **non attribuable** : rien dans ses octets n'indique cryptfile, ni les
options choisies. Le contenu n'est pas mieux protégé que dans un fichier ordinaire.

« Déni plausible » désigne souvent plus que cela : pouvoir montrer un faux contenu crédible
sous la contrainte [1], ou nier que des données existent [2]. **cryptfile ne fait ni l'un ni
l'autre.** Pour ce besoin, regardez les volumes cachés de
[VeraCrypt](https://veracrypt.io/), et leurs nombreuses précautions d'emploi.

## Ce qui peut trahir le fichier

### Sa taille

La taille n'est pas cachée. Elle vaut le contenu, compressé ou non, plus une quantité
connue. Avec certains réglages, elle suit en plus une règle fixe :

| Réglages | Règle | Une taille au hasard la suit |
|---|---|---|
| **Résister aux petits dégâts** | Blocs de 136 octets | Environ 1 fois sur 135 |
| **Dossier sans « Réduire la taille »** | Blocs de 512 octets | Environ 1 fois sur 530 |
| Autres réglages | Aucune règle trouvée | |

- Un seul fichier qui suit la règle ne prouve rien. Plusieurs ensemble sont très suspects.
- cryptfile affiche un avertissement avec les deux premiers réglages. Il ne les interdit
  pas : mieux résister aux dégâts peut compter davantage que la discrétion.
- Sans compression, la taille exacte d'un fichier d'origine se déduit. Quelqu'un qui en
  possède une copie peut faire le rapprochement. Avec la compression, la taille dépend du
  contenu, et renseigne donc aussi sur lui [3].
- « Cacher la taille exacte » est refusé dans ce mode : voir la proposition plus bas.

### Sa présence

Un fichier aléatoire est rare, et des outils savent le chercher [4]. La documentation de
VeraCrypt estime qu'il n'existe pratiquement **aucune explication plausible** à un fichier
qui ne contient que des données aléatoires [5]. Aucun format ne corrige cela.

### Ce qui l'entoure

- Son nom : `rapport.pdf.bin` garde celui de l'original. Donnez-lui un nom neutre.
- L'original, s'il est resté à côté ou s'il en existe une copie.
- Windows et les logiciels, qui gardent des traces des programmes et fichiers ouverts. Des
  chercheurs ont ainsi révélé des volumes cachés TrueCrypt [6].
- Un reste `.cryptfile-….tmp` après un arrêt brutal.
- Plusieurs versions du même fichier, comparées entre elles.

Refuser de donner un mot de passe peut aussi avoir des conséquences légales selon le pays.

## Fragilité

- Les 56 premiers octets (sel et nonce) ne peuvent pas être réparés : une redondance à cet
  endroit se verrait. Un seul octet abîmé rend le fichier **irrécupérable**. Gardez-en une
  copie.
- Un octet abîmé dans les 32 derniers (tag) a le même effet, comme pour tout fichier au
  format 2.
- Un mauvais mot de passe, un fichier étranger et un début abîmé donnent le même message :
  rien ne permet de les distinguer.

## Proposition : cacher aussi la taille (non réalisée)

**Ne l'implémentez pas avant la validation décrite plus bas.**

Le défaut vient d'un choix du format 2 : le remplissage est ajouté *hors* de l'enveloppe,
suivi de sa longueur en clair. TLS 1.3 [7] et OpenPGP [8] le placent à l'*intérieur* de la
partie chiffrée. Un format 3 ferait de même, sans nouvel algorithme de chiffrement :

```text
Format 2   [sel][nonce] ( en-tête | blocs | tag )
Format 3   [sel][nonce] ( en-tête | blocs | tag | remplissage | longueur )
```

L'emplacement suit donc des standards. **La quantité à ajouter, elle, n'est pas réglée** :

- Padmé [9] cache la taille du contenu, mais donne des tailles « rondes », qui signeraient
  le fichier : entre 1 et 2 Mio, une taille au hasard suit sa règle 1 fois sur 32 768.
- Un ajout uniforme est presque optimal pour un seul fichier [10], mais parmi les pires
  choix si plusieurs versions sont observées [11].
- Combiner les deux paraît prometteur dans une simulation, mais aucune publication trouvée
  ne valide cette combinaison pour des fichiers.

À faire valider par un cryptographe indépendant :

1. la loi de tirage, son plafond et l'adversaire visé ;
2. la protection du remplissage et de sa longueur par le MAC ;
3. l'enveloppe non authentifiée autour d'un contenu qui l'est ;
4. les deux clés dérivées du même mot de passe, pour l'enveloppe et pour le contenu.

Ajouter le remplissage dans l'archive ou après le gzip éviterait de changer de format, mais
ne règle pas Reed-Solomon et dépend de la même loi. Cette voie n'est donc pas retenue.

Un fichier au format 3 serait annoncé par la version actuelle comme « version non
supportée », jamais comme abîmé. Les fichiers au format 2 resteraient lisibles.

## Sources

1. Canetti et al., *Deniable Encryption*, CRYPTO 1997.
   <https://doi.org/10.1007/BFb0052229>
2. Chen et al., *SoK: Plausibly Deniable Storage*, PoPETs 2022.
   <https://doi.org/10.2478/popets-2022-0039>
3. Kelsey, *Compression and Information Leakage of Plaintext*, FSE 2002.
   <https://doi.org/10.1007/3-540-45661-9_21>
4. TCHunt-ng. <https://github.com/antagon/TCHunt-ng>
5. VeraCrypt, *Plausible Deniability*.
   <https://veracrypt.io/en/Plausible%20Deniability.html>
6. Czeskis et al., *Defeating Encrypted and Deniable File Systems*, USENIX HotSec 2008.
   <https://www.usenix.org/legacy/event/hotsec08/tech/full_papers/czeskis/czeskis_html/>
7. RFC 8446, sections 5.4 et E.3. <https://www.rfc-editor.org/rfc/rfc8446>
8. RFC 9580, sections 5.14 et 13.11. <https://www.rfc-editor.org/rfc/rfc9580>
9. Nikitin et al., *Reducing Metadata Leakage … with PURBs*, PoPETs 2019.
   <https://doi.org/10.2478/popets-2019-0056>
10. Tezcan et Vaudenay, *On Hiding a Plaintext Length by Preencryption*, ACNS 2011.
    <https://doi.org/10.1007/978-3-642-21554-4_20>
11. Degabriele, *Hiding the Lengths of Encrypted Messages via Gaussian Padding*, CCS 2021.
    <https://doi.org/10.1145/3460120.3484590>
