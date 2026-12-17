# Utilisation des commandes
## audit-settings
La commande `audit-settings` vérifie les paramètres de la stratégie d'audit du journal d'événements Windows et les compare aux paramètres recommandés par [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) et l'[Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` indique le nombre de [règles Sigma](https://github.com/SigmaHQ/sigma) capables de détecter des événements dans cette catégorie.

### Exemples de la commande `audit-settings`
Vérifier avec les paramètres recommandés par défaut de Yamato Security et enregistrer les résultats au format CSV :  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Vérifier avec les paramètres recommandés par l'Australian Signals Directorate et enregistrer les résultats au format CSV :  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Vérifier avec les paramètres recommandés par Microsoft pour les systèmes d'exploitation Server et afficher les résultats dans une interface graphique :  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Vérifier avec les paramètres recommandés par Microsoft pour les systèmes d'exploitation Client et afficher les résultats sous forme de tableau :  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
La commande `audit-filesize` vérifie la taille des fichiers des journaux d'événements Windows et la compare aux paramètres recommandés par Yamato Security.

### Exemples de la commande `audit-filesize`
Vérifier la taille des fichiers du journal d'événements Windows avec les recommandations de Yamato Security et enregistrer les résultats au format CSV :  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

Vérifie la journalisation W3C d’IIS et l’audit Windows en lecture seule. Elle indique aussi la journalisation recommandée pour les investigations : des champs W3C supplémentaires, X-Forwarded-For, une copie ETW du journal des requêtes et le journal de configuration d’IIS.

`.\WELA.ps1 audit-iis`

## audit-sacl

Vérifie l’audit des fichiers et des clés de registre en lecture seule.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
La commande `configure` définit la stratégie d'audit du journal d'événements Windows et la taille des fichiers recommandées.

#### Exemples de la commande `configure`
Appliquer les paramètres recommandés par Yamato Security (avec une invite de confirmation avant de modifier les paramètres) :
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA sauvegarde automatiquement les paramètres avant toute modification. Exécutez ces commandes en tant qu’administrateur pour créer une sauvegarde manuelle et afficher les identifiants. Les événements sont exclus de la sauvegarde.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Restaurez les paramètres sur le même ordinateur. Vérifiez l’aperçu, car la restauration d’une sauvegarde manuelle peut écraser des modifications ultérieures.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

Configure les journaux IIS et l’audit Windows associé. Le groupe `DfirLogging` ajoute les champs W3C recommandés et le champ personnalisé X-Forwarded-For, envoie aussi les requêtes vers ETW et active les journaux d’événements `Microsoft-IIS-Logging/Logs` et `Microsoft-IIS-Configuration/Operational`.

`.\WELA.ps1 configure-iis`

## configure-sacl

Configure la stratégie d’audit et les entrées SACL ciblées.

`.\WELA.ps1 configure-sacl`

### Sauvegarde et restauration

Exécutez les commandes en tant qu’administrateur. Les deux commandes de configuration sauvegardent les paramètres concernés localement. Utilisez l’identifiant de la commande correspondante sur le même ordinateur. `W3cLogging` et `DfirLogging` partagent une sauvegarde AppCmd. WELA ne la restaure que si le groupe sélectionné a modifié la configuration IIS. Cette opération arrête IIS et rétablit sa configuration sur tout le serveur. IIS continue de fonctionner si seuls les paramètres des journaux d’événements sont restaurés.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### Exemples de la commande `update-rules`
Mettre à jour les fichiers de configuration des règles Sigma de WELA :  
```
./WELA.ps1 update-rules
```
