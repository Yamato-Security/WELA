# Uso de comandos
## audit-settings
El comando `audit-settings` comprueba la configuración de la política de auditoría del registro de eventos de Windows y la compara con la configuración recomendada de [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) y [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` indica el número de [reglas Sigma](https://github.com/SigmaHQ/sigma) que pueden detectar eventos dentro de esa categoría.

### Ejemplos del comando `audit-settings`
Comprobar con la configuración recomendada predeterminada de Yamato Security y guardar los resultados en CSV:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Comprobar con la configuración recomendada de Australian Signals Directorate y guardar los resultados en CSV:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Comprobar con la configuración recomendada de Microsoft para SO de servidor y mostrar los resultados en una GUI:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Comprobar con la configuración recomendada de Microsoft para SO de cliente y mostrar los resultados en formato de tabla:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
El comando `audit-filesize` comprueba el tamaño de archivo de los registros de eventos de Windows y lo compara con la configuración recomendada de las recomendaciones de Yamato Security.

### Ejemplos del comando `audit-filesize`
Comprobar el tamaño de archivo del registro de eventos de Windows con las recomendaciones de Yamato Security y guardar los resultados en CSV:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

Comprueba los registros W3C de IIS y la auditoría de Windows sin modificar la configuración. También muestra el registro recomendado para investigaciones: más campos W3C, X-Forwarded-For, una copia ETW del registro de solicitudes y el registro de configuración de IIS.

`.\WELA.ps1 audit-iis`

## audit-sacl

Comprueba la auditoría de archivos y claves del Registro en modo de solo lectura.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
El comando `configure` establece la política de auditoría del registro de eventos de Windows y el tamaño de archivo recomendados.

#### Ejemplos del comando `configure`
Aplicar la configuración recomendada de Yamato Security (con solicitud de confirmación antes de cambiar la configuración):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA guarda una copia de los ajustes antes de modificarlos. Ejecute estos comandos como administrador para crear una copia manual y listar los identificadores. La copia no incluye los eventos.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Restaure los ajustes en el mismo equipo. Revise la vista previa, ya que una copia manual puede sobrescribir cambios posteriores.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

Configura los registros de IIS y la auditoría de Windows asociada. El grupo `DfirLogging` añade los campos W3C recomendados y el campo personalizado X-Forwarded-For, escribe las solicitudes también en ETW y habilita los registros de eventos `Microsoft-IIS-Logging/Logs` y `Microsoft-IIS-Configuration/Operational`.

`.\WELA.ps1 configure-iis`

## configure-sacl

Configura la directiva de auditoría y las entradas SACL específicas.

`.\WELA.ps1 configure-sacl`

### Copia de seguridad y restauración

Ejecute los comandos como administrador. Ambos comandos de configuración guardan una copia local de los ajustes afectados. Use el ID del comando correspondiente en el mismo equipo. `W3cLogging` y `DfirLogging` comparten una copia de seguridad de AppCmd. WELA solo la restaura si el grupo seleccionado modificó la configuración de IIS. Esta operación detiene IIS y revierte la configuración de IIS de todo el servidor. Si solo se restauran los ajustes de los registros de eventos, IIS sigue en ejecución.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### Ejemplos del comando `update-rules`
Actualizar los archivos de configuración de reglas Sigma de WELA:  
```
./WELA.ps1 update-rules
```
