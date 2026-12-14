# Pour commencer

## Prérequis
* Windows PowerShell 5.1 ou PowerShell Core
* Exécuter PowerShell avec des privilèges d'administrateur

## Téléchargements

Veuillez télécharger la dernière version stable de WELA depuis la page [Releases](https://github.com/Yamato-Security/wela/releases).

Chaque release propose deux téléchargements :

* **Zip de la release** (`wela-<version>.zip`) : `WELA.ps1` et un dossier `config`. Utilisez-le sur les ordinateurs qui journalisent les blocs de script PowerShell, car seul le script lui-même est journalisé.
* **Fichier unique** (`WELA.ps1`) : les fichiers de configuration sont intégrés, il n'y a donc qu'un seul fichier à copier. Lorsque la journalisation des blocs de script est activée, chaque exécution journalise l'intégralité du fichier de 1,7 Mo. Un dossier `config` placé à côté est prioritaire sur les copies intégrées.

## Exécution de WELA
1. Décompressez le [fichier zip de la release](https://github.com/Yamato-Security/wela/releases) ou copiez le fichier unique `WELA.ps1`.
2. Ouvrez PowerShell avec des **privilèges d'administrateur**.
3. `./WELA.ps1 help` pour exécuter WELA et afficher l'aide d'utilisation.
