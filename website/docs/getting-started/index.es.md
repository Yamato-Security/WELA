# Primeros pasos

## Requisitos previos
* Windows PowerShell 5.1 o PowerShell Core
* Ejecutar PowerShell con privilegios de administrador

## Descargas

Descargue la última versión estable de WELA desde la página de [Releases](https://github.com/Yamato-Security/wela/releases).

Cada versión ofrece dos descargas:

* **ZIP de la versión** (`wela-<versión>.zip`): `WELA.ps1` y una carpeta `config`. Úselo en equipos que registran los bloques de script de PowerShell, ya que solo se registra el propio script.
* **Archivo único** (`WELA.ps1`): incluye los archivos de configuración, por lo que solo hay que copiar un archivo. Con el registro de bloques de script habilitado, cada ejecución registra el archivo completo de 1,7 MB. Una carpeta `config` junto a él tiene prioridad sobre las copias integradas.

## Ejecutar WELA
1. Descomprima el [archivo zip de la versión](https://github.com/Yamato-Security/wela/releases) o copie el archivo único `WELA.ps1`.
2. Abra PowerShell con **privilegios de administrador**.
3. `./WELA.ps1 help` para ejecutar WELA y ver el uso de la ayuda.
