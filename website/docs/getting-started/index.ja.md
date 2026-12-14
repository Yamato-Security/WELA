# はじめに

## 前提要件
* PowerShell 5.1+
* PowerShellをAdministrator権限で実行する

## ダウンロード

[リリースページ](https://github.com/Yamato-Security/wela/releases)から最新の安定版WELAをダウンロードしてください。

各リリースには2種類のダウンロードがあります。

* **リリースzip**(`wela-<バージョン>.zip`):`WELA.ps1`と`config`フォルダーが入っています。記録されるのはスクリプト本体だけなので、PowerShellのスクリプトブロックログを記録しているコンピューターではこちらを使ってください。
* **単一ファイル**(`WELA.ps1`):設定ファイルが組み込まれているため、コピーするファイルは1つだけです。スクリプトブロックログが有効な場合、実行するたびに1.7 MBのファイル全体が記録されます。同じ場所に`config`フォルダーがあれば、組み込みの設定よりも優先されます。

## WELAの実行
1.  [release zip file](https://github.com/Yamato-Security/wela/releases)を展開するか、単一ファイルの`WELA.ps1`をコピーする。
2. **Administrator権限**でPowerShellを開く。
3. `./WELA.ps1 help`を実行する
