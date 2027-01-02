# Fabriquer les paquets de cryptfile

Ce document explique comment fabriquer les versions portables et l'installeur. Pour
utiliser cryptfile, voir le [README](README.md).

## Ce qui est fabriqué

| Fichier, dans `target/dist/` | Contenu |
|---|---|
| `cryptfile-…-windows-x64-portable.exe` | Le programme seul, à ouvrir directement |
| `cryptfile-…-windows-x64-licences.txt` | Licences des bibliothèques, à publier avec lui |
| `cryptfile-…-windows-x64-setup.exe` | Installeur et désinstalleur Windows, en français |
| `cryptfile-…-linux-x64-portable.tar.gz` | Un dossier à décompresser, sans installation |
| `SHA256SUMS.txt` | Empreinte de chaque fichier |

L'installeur et l'archive Linux contiennent aussi un mode d'emploi court, la licence GPL et
celles des bibliothèques (`LICENCES-TIERCES.txt`). Il n'y a pas d'installeur pour Linux.

## Prérequis

Sous Windows, avec PowerShell 7 :

```powershell
winget install --exact --id JRSoftware.InnoSetup
winget install --exact --id zig.zig
rustup target add x86_64-unknown-linux-gnu
cargo install --locked cargo-zigbuild
```

Les trois dernières lignes ne servent qu'à la version Linux. `zig` permet de la compiler
depuis Windows, pour des systèmes plus anciens que celui du développeur.

## Fabrication

```powershell
pwsh -File packaging/build.ps1              # tout
pwsh -File packaging/build.ps1 -SkipLinux   # Windows seulement
```

Lancez d'abord les contrôles du [README](README.md#développement), puis commitez. Le script
n'envoie rien sur Internet. S'il reste des modifications non commitées, il prévient, et le
paquet se présente comme un essai : la GPL demande d'indiquer le code source exact.

Il refuse de continuer si le programme Windows a besoin de Visual C++, ou si l'un des
programmes contient le dossier personnel du développeur, donc son nom d'utilisateur.

## Publication

Une version publiée porte l'étiquette `v` suivie du numéro de `Cargo.toml`, sur le commit
exact qui a servi à la fabrication, une fois ses contrôles GitHub réussis. Elle fournit le
programme, ses licences, son empreinte SHA-256 et un lien vers son code source.

Ne remplacez jamais un fichier déjà publié : changez le numéro de version.

## Choix de l'installeur

- **Droits** : il propose une installation pour l'utilisateur seul, sans droits
  d'administrateur, ou pour tout le PC.
- **cryptfile ouvert** : la mise à jour et la désinstallation sont refusées. Fermer le
  programme de force pourrait interrompre une opération.
- **Désinstallation** : elle retire seulement les fichiers installés. Vos fichiers, chiffrés
  ou non, ne sont jamais touchés.
- **Fichiers `.crypt`** : un double-clic ne les ouvre pas dans cryptfile. Il faudrait que le
  programme accepte un fichier au lancement, ce qu'il ne fait pas.

## Limites

- **Pas de signature** : Windows peut afficher « Éditeur inconnu » ou bloquer le premier
  lancement (SmartScreen). Seul un certificat de signature de code éviterait cela.
- **Empreintes** : elles détectent un fichier abîmé. Elles ne protègent d'un fichier
  remplacé que si vous les obtenez par une autre source.
- **Systèmes** : Windows 10 ou 11 et Linux, en 64 bits (x86-64). Sous Linux, il faut la
  glibc 2.31 ou plus récente (Debian 11, Ubuntu 20.04) et un bureau graphique. Sous X11,
  le paquet système `libxkbcommon-x11-0` (Debian, Ubuntu) est aussi nécessaire.
- **Traces** : cryptfile n'enregistre aucun réglage. Le système peut quand même garder la
  liste des fichiers ouverts et des programmes lancés.
