# 開始使用

## 先決條件
* Windows PowerShell 5.1 或 PowerShell Core
* 以系統管理員權限執行 PowerShell

## 下載

請從 [Releases](https://github.com/Yamato-Security/wela/releases) 頁面下載最新的穩定版 WELA。

每個版本提供兩種下載：

* **版本 zip 檔**（`wela-<版本>.zip`）：包含 `WELA.ps1` 和 `config` 資料夾。由於只會記錄指令碼本身，請在會記錄 PowerShell 指令碼區塊的電腦上使用此版本。
* **單一檔案**（`WELA.ps1`）：已內建設定檔，只需複製一個檔案。啟用指令碼區塊記錄時，每次執行都會記錄整個 1.7 MB 的檔案。若旁邊有 `config` 資料夾，會優先使用其中的檔案，而非內建的副本。

## 執行 WELA
1. 解壓縮 [release zip 檔案](https://github.com/Yamato-Security/wela/releases)，或複製單一檔案 `WELA.ps1`。
2. 以**系統管理員權限**開啟 PowerShell。
3. 執行 `./WELA.ps1 help` 來啟動 WELA 並檢視說明用法。
