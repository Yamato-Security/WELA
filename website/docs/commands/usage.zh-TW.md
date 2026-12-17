# 指令使用方式
## audit-settings
`audit-settings` 指令會檢查 Windows 事件日誌的稽核原則設定，並將其與 [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings)、[Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) 以及 [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding) 的建議設定進行比較。
`RuleCount` 表示能夠偵測該類別中事件的 [Sigma 規則](https://github.com/SigmaHQ/sigma)數量。

### `audit-settings` 指令範例
使用預設的 Yamato Security 建議設定進行檢查，並將結果儲存為 CSV：  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

使用 Australian Signals Directorate 的建議設定進行檢查，並將結果儲存為 CSV：  
```
./WELA.ps1 audit-settings -Baseline ASD
```

使用 Microsoft 建議的 Server OS 設定進行檢查，並以 GUI 顯示結果：  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

使用 Microsoft 建議的 Client OS 設定進行檢查，並以表格格式顯示結果：  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
`audit-filesize` 指令會檢查 Windows 事件日誌的檔案大小，並將其與 Yamato Security 的建議設定進行比較。

### `audit-filesize` 指令範例
使用 Yamato Security 的建議檢查 Windows 事件日誌檔案大小，並將結果儲存為 CSV：  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## audit-iis

以唯讀方式檢查 IIS W3C 記錄及 Windows 稽核設定。也會列出調查時建議的記錄設定：其他 W3C 欄位、X-Forwarded-For、要求記錄的 ETW 副本，以及 IIS 設定記錄。

`.\WELA.ps1 audit-iis`

## audit-sacl

以唯讀方式檢查檔案與登錄機碼的稽核設定。

`.\WELA.ps1 audit-sacl -OutType csv`

## configure
`configure` 指令會設定建議的 Windows 事件日誌稽核原則與檔案大小。

#### `configure` 指令範例
套用 Yamato Security 的建議設定（變更設定前會出現確認提示）：
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

WELA 會在變更設定前自動備份。以系統管理員身分執行下列命令，即可手動備份並列出備份 ID。備份不包含事件記錄。

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

請在原電腦上還原設定。還原手動備份可能會覆寫之後的變更，請先檢查預覽內容。

```powershell
$id = Read-Host 'WELA-CONFIG ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

## configure-iis

設定 IIS 記錄及相關的 Windows 稽核功能。`DfirLogging` 群組會加入建議的 W3C 欄位與 X-Forwarded-For 自訂欄位，同時將要求寫入 ETW，並啟用 `Microsoft-IIS-Logging/Logs` 與 `Microsoft-IIS-Configuration/Operational` 事件記錄。

`.\WELA.ps1 configure-iis`

## configure-sacl

設定稽核原則與指定物件的 SACL 項目。

`.\WELA.ps1 configure-sacl`

### 備份與還原

請以系統管理員身分執行。這兩個設定命令會分別在本機備份要變更的設定。請在同一部電腦上使用對應命令的備份 ID。`W3cLogging` 和 `DfirLogging` 共用一份 AppCmd 備份。只有所選群組曾變更 IIS 設定時，WELA 才會還原此備份。這項操作會停止 IIS，並還原整部伺服器的 IIS 設定。若只還原事件記錄設定，IIS 會繼續執行。

- `.\WELA.ps1 configure-iis -Action ListBackups`
- `.\WELA.ps1 configure-iis -Action Restore -Backup <ID>`
- `.\WELA.ps1 configure-sacl -Action ListBackups`
- `.\WELA.ps1 configure-sacl -Action Restore -Backup <ID>`

## update-rules
#### `update-rules` 指令範例
更新 WELA 的 Sigma 規則設定檔：  
```
./WELA.ps1 update-rules
```
