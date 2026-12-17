# Befehlsverwendung
## audit-settings
Der Befehl `audit-settings` überprüft die Einstellungen der Überwachungsrichtlinie des Windows-Ereignisprotokolls und vergleicht sie mit den empfohlenen Einstellungen von [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) und [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` gibt die Anzahl der [Sigma-Regeln](https://github.com/SigmaHQ/sigma) an, die Ereignisse innerhalb dieser Kategorie erkennen können.

### `audit-settings`-Befehlsbeispiele
Mit den standardmäßig empfohlenen Einstellungen von Yamato Security überprüfen und Ergebnisse als CSV speichern:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Mit den empfohlenen Einstellungen des Australian Signals Directorate überprüfen und Ergebnisse als CSV speichern:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Mit den von Microsoft empfohlenen Einstellungen für Server-Betriebssysteme überprüfen und Ergebnisse in einer GUI anzeigen:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Mit den von Microsoft empfohlenen Einstellungen für Client-Betriebssysteme überprüfen und Ergebnisse im Tabellenformat anzeigen:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
Der Befehl `audit-filesize` überprüft die Dateigröße der Windows-Ereignisprotokolle und vergleicht sie mit den Empfehlungen von Yamato Security.

### `audit-filesize`-Befehlsbeispiele
Die Dateigröße des Windows-Ereignisprotokolls mit den Empfehlungen von Yamato Security überprüfen und Ergebnisse als CSV speichern:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

Prüft die IIS-W3C-Protokollierung und die Windows-Überwachung ohne Änderungen. Zusätzlich zeigt der Befehl die für Untersuchungen empfohlene Protokollierung: weitere W3C-Felder, X-Forwarded-For, eine ETW-Kopie des Anforderungsprotokolls und das IIS-Konfigurationsprotokoll.

`.\WELA.ps1 audit-iis`

## audit-sacl

Prüft die Überwachung von Dateien und Registrierungsschlüsseln ohne Änderungen.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
Der Befehl `configure` legt die empfohlene Überwachungsrichtlinie und Dateigröße des Windows-Ereignisprotokolls fest.

#### `configure`-Befehlsbeispiele
Die von Yamato Security empfohlenen Einstellungen anwenden (mit Bestätigungsaufforderung vor dem Ändern der Einstellungen):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA sichert die Einstellungen vor Änderungen automatisch. Mit diesen Befehlen erstellen Sie als Administrator eine manuelle Sicherung und zeigen die IDs an. Ereigniseinträge sind nicht enthalten.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Stellen Sie die Einstellungen auf demselben Computer wieder her. Prüfen Sie die Vorschau, da eine manuelle Sicherung spätere Änderungen überschreiben kann.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

Konfiguriert die IIS-Protokollierung und die zugehörige Windows-Überwachung. Die Gruppe `DfirLogging` ergänzt die empfohlenen W3C-Felder und das benutzerdefinierte Feld X-Forwarded-For, schreibt Anforderungen zusätzlich nach ETW und aktiviert die Ereignisprotokolle `Microsoft-IIS-Logging/Logs` und `Microsoft-IIS-Configuration/Operational`.

`.\WELA.ps1 configure-iis`

## configure-sacl

Konfiguriert die Überwachungsrichtlinie und gezielte SACL-Einträge.

`.\WELA.ps1 configure-sacl`

### Sicherung und Wiederherstellung

Führen Sie die Befehle als Administrator aus. Beide Konfigurationsbefehle sichern die betroffenen Einstellungen lokal. Verwenden Sie die ID des jeweiligen Befehls auf demselben Computer. `W3cLogging` und `DfirLogging` teilen sich eine AppCmd-Sicherung. WELA spielt sie nur ein, wenn die ausgewählte Gruppe die IIS-Konfiguration geändert hat. Dabei wird IIS angehalten und die IIS-Konfiguration des gesamten Servers zurückgesetzt. Werden nur Einstellungen der Ereignisprotokolle wiederhergestellt, läuft IIS weiter.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### `update-rules`-Befehlsbeispiele
Die Sigma-Regel-Konfigurationsdateien von WELA aktualisieren:  
```
./WELA.ps1 update-rules
```
