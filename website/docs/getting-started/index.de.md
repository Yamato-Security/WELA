# Erste Schritte

## Voraussetzungen
* Windows PowerShell 5.1 oder PowerShell Core
* Ausführen von PowerShell mit Administratorrechten

## Downloads

Bitte laden Sie die neueste stabile Version von WELA von der Seite [Releases](https://github.com/Yamato-Security/wela/releases) herunter.

Jede Version bietet zwei Downloads:

* **Release-ZIP** (`wela-<Version>.zip`): `WELA.ps1` und ein Ordner `config`. Verwenden Sie es auf Computern, die PowerShell-Skriptblöcke protokollieren, da nur das Skript selbst protokolliert wird.
* **Einzeldatei** (`WELA.ps1`): Die Konfigurationsdateien sind integriert, sodass nur eine Datei kopiert werden muss. Bei aktivierter Skriptblockprotokollierung wird bei jeder Ausführung die gesamte 1,7-MB-Datei protokolliert. Ein Ordner `config` daneben hat Vorrang vor den integrierten Kopien.

## WELA ausführen
1. Entpacken Sie die [Release-ZIP-Datei](https://github.com/Yamato-Security/wela/releases) oder kopieren Sie die Einzeldatei `WELA.ps1`.
2. Öffnen Sie PowerShell mit **Administratorrechten**.
3. `./WELA.ps1 help`, um WELA auszuführen und die Hilfe zur Verwendung anzuzeigen.
