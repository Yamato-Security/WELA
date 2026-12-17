# Uso de Comandos
## audit-settings
O comando `audit-settings` verifica as configurações da política de auditoria do log de eventos do Windows e as compara com as configurações recomendadas da [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), da [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) e da [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` indica o número de [regras Sigma](https://github.com/SigmaHQ/sigma) que podem detectar eventos dentro daquela categoria.

### exemplos do comando `audit-settings`
Verifique com as configurações recomendadas padrão da Yamato Security e salve os resultados em CSV:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Verifique com as configurações recomendadas da Australian Signals Directorate e salve os resultados em CSV:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Verifique com as configurações recomendadas da Microsoft para SO Server e exiba os resultados em uma GUI:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Verifique com as configurações recomendadas da Microsoft para SO Client e exiba os resultados em formato de tabela:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
O comando `audit-filesize` verifica o tamanho dos arquivos dos logs de eventos do Windows e os compara com as configurações recomendadas pela Yamato Security.

### exemplos do comando `audit-filesize`
Verifique o tamanho do arquivo do log de eventos do Windows com as recomendações da Yamato Security e salve os resultados em CSV:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

Verifica o registro W3C do IIS e a auditoria do Windows em modo somente leitura. Também mostra o registro recomendado para investigações: mais campos W3C, X-Forwarded-For, uma cópia ETW do log de solicitações e o log de configuração do IIS.

`.\WELA.ps1 audit-iis`

## audit-sacl

Verifica a auditoria de arquivos e chaves do Registro em modo somente leitura.

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
O comando `configure` define a política de auditoria recomendada do log de eventos do Windows e o tamanho do arquivo.

#### exemplos do comando `configure`
Aplique as configurações recomendadas da Yamato Security (com prompt de confirmação antes de alterar as configurações):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

O WELA salva as configurações automaticamente antes de alterá-las. Execute estes comandos como administrador para criar um backup manual e listar os IDs. O backup não inclui os registros de eventos.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Restaure as configurações no mesmo computador. Confira a prévia, pois restaurar um backup manual pode sobrescrever alterações posteriores.

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

Configura os logs do IIS e a auditoria do Windows associada. O grupo `DfirLogging` adiciona os campos W3C recomendados e o campo personalizado X-Forwarded-For, grava as solicitações também no ETW e habilita os logs de eventos `Microsoft-IIS-Logging/Logs` e `Microsoft-IIS-Configuration/Operational`.

`.\WELA.ps1 configure-iis`

## configure-sacl

Configura a política de auditoria e as entradas de SACL específicas.

`.\WELA.ps1 configure-sacl`

### Backup e restauração

Execute os comandos como administrador. Os dois comandos de configuração salvam um backup local das configurações afetadas. Use o ID do comando correspondente no mesmo computador. `W3cLogging` e `DfirLogging` compartilham o mesmo backup do AppCmd. O WELA só o restaura se o grupo selecionado alterou a configuração do IIS. Essa operação interrompe o IIS e reverte a configuração do IIS em todo o servidor. Se apenas as configurações dos logs de eventos forem restauradas, o IIS continuará em execução.

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### exemplos do comando `update-rules`
Atualize os arquivos de configuração das regras Sigma do WELA:  
```
./WELA.ps1 update-rules
```
