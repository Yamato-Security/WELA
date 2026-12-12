# コマンド使用例
## audit-settings
`audit-settings`コマンドは、Windowsイベントログ監査ポリシー設定を評価し、[Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings)、[Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)、[Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)の推奨設定と比較します。
RuleCountは、そのカテゴリ内のイベントを検出できる[Sigmaルール](https://github.com/SigmaHQ/sigma)の数を示します。

#### `audit-settings` command examples
YamatoSecurityの推奨設定でチェックし、CSV形式で保存する:
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Australian Signals Directorateの推奨設定でチェックし、CSV形式で保存する:
```
./WELA.ps1 audit-settings -Baseline ASD
```

Microsoftの推奨設定(Server)でチェックし、GUI形式で表示する:
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Microsoftの推奨設定(Client)でチェックし、Table形式で表示する:
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
`audit-filesize`コマンドは、Windowsイベントログファイルサイズを評価し、Yamato Securityの推奨設定と比較します。

#### `audit-filesize` command examples
WindowsイベントログファイルサイズをYamatoSecurityの推奨設定でチェックし、CSV形式で保存する:
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## configure 
`configure`コマンドは、推奨のWindowsイベントログ監査ポリシーとファイルサイズを設定します。

#### `configure` command examples
Yamato Securityの推奨設定を適用する（設定変更時に確認プロンプトを表示）:
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

Australian Signals Directorateの推奨設定を自動で適用する:
```
./WELA.ps1 configure -Baseline ASD -auto
```

## iis-auditing
`iis-auditing`コマンドは、IISサーバーで**NemesIIS (CVE-2026-142748)**と**IIS2Bleed (CVE-2026-145705)**の検知に必要なログ設定を確認し、必要に応じて設定します。
2種類のルールはそれぞれ別のログを読みます:

| ルール | 読むログ | 必要な設定 |
| --- | --- | --- |
| Hayabusa: *IIS Worker Reading ASP.NET Web Administration Page From WinSxS* (SigmaHQ #6747) | Security 4663 | ファイルシステムの成功監査と、WinSxSの`aspnet_webadmin`の`default.aspx`ファイルへのReadData監査エントリ(SACL) |
| Hayabusa: *ASP.NET Auto-Generated Machine Key Registry Access* (SigmaHQ #6750) | Security 4663 | レジストリの成功監査と、ASP.NETの`AutoGenKeys`キーへの値の照会/サブキーの列挙の監査エントリ |
| Kumade `sigma-scan`のNemesIISルール | IIS W3Cログ | `date`、`time`、`cs-uri-stem`、`cs-uri-query` |
| Kumade `sigma-scan`のIIS2Bleedルールと相関ルール | IIS W3Cログ | `date`、`time`、`c-ip`、`cs-uri-stem`、`sc-status`、`sc-substatus`、`sc-win32-status`と、すべてのリクエストの記録(相関ルールは同じクライアントからの404と、その後の206を組み合わせます) |

既定のアクション`Audit`は読み取りのみです。各設定を`[OK]`、`[MISSING]`、`[BLOCKED]`、`[UNKNOWN]`で表示し、各ルールを`[READY]`、`[MISSING]`(不足している設定つき)、`[N/A]`(IISがインストールされていない場合など)で表示します。監査ポリシーと監査エントリは管理者しか読めないため、管理者として実行してください。

`-IisAuditAction Configure`は、予定している変更を一覧表示し、確認したうえで(`-Auto`を指定した場合は確認なしで)不足している設定だけを追加します。`-IisAuditControl`で、次の3つのグループのうち変更するものを選べます:

- `AuditPolicy`: レガシーのカテゴリ監査ポリシーがサブカテゴリ監査ポリシーを上書きしないように`SCENoApplyLegacyAuditPolicy=1`を設定し、*ファイルシステム*と*レジストリ*の**成功**監査を有効にします。失敗監査は変更しません。`SCENoApplyLegacyAuditPolicy`に想定外の値がある場合はその値を残し、サブカテゴリも変更しません。
- `Sacl`: **既存の**`AutoGenKeys`キー(とそのサブキー)と、WinSxSの`aspnet_webadmin`の`default.aspx`ファイルに、`Everyone`の成功監査エントリを1つ追加します。書き込むのはSACLだけなので、TrustedInstallerが所有するWinSxSのファイルでも、所有者、DACL、既存の監査エントリはそのまま残ります。存在しないキーやファイルは作成せず、IISがないホストには監査エントリを追加しません。`AutoGenKeys`はASP.NETがアプリケーションプールを初めて起動した後に作成されるため、最初のASP.NETアプリケーションが動いた後にもう一度実行してください。
- `W3cLogging`: `appcmd.exe`を使い、サイトの既定値(セントラルW3Cモードの場合はセントラルW3Cログ)と、独自のログ設定を持つサイトに不足しているフィールドを追加し、W3C形式でファイルに書き出すようにします。また、サーバーと、それを上書きしているアプリケーションに`dontLog=false`と`selectiveLogging=LogAll`を設定します。既存のフィールドの順序は変わりません。最初のIISの変更の前に`WELA-<タイムスタンプ>`という名前のIIS構成バックアップを作成し、復元方法(`appcmd restore backup <名前>`)を表示します。

次の2つの状態は、ログのフィールド以外も変わってしまうため、`[BLOCKED]`として報告し、変更しません:

- IISの**HTTPログ**の役割サービス(`HttpLoggingModule`)がインストールされていない、または有効になっていない。これがないとIISはサイトのログを一切書きません。`Install-WindowsFeature Web-Http-Logging`またはDISMの`IIS-HttpLogging`機能でインストールしてください。たとえば、GitHubのホステッドWindowsイメージにはこれが含まれていないIISが入っています。
- W3Cのテキストログを書かないセントラル**バイナリ**ログ。`centralLogFileMode`を変更するとすべてのサイトのログの書き出し先が変わるため、意図して変更してください。

各設定は書き込む直前にもう一度読み取り、書き込んだ後に読み戻して確認します。2回目の実行では何も変更しません。設定を読み取れなかった場合、変更できなかった場合、または`[BLOCKED]`の場合は終了コード`1`で終了します。Security 4663にはキーは記録されますが、どの値を読んだかは記録されません。また、Hayabusaのルールが対象とするのは`w3wp.exe`、`powershell.exe`、`pwsh.exe`、`reg.exe`だけです。これらの設定はイベントやログ行が記録されるための前提条件であり、ルールが実際に一致することを保証するものではありません。WinSxSのファイルの監査エントリはWindowsが.NETコンポーネントを更新したときに置き換えられることがあるため、更新後に`iis-auditing`をもう一度実行してください。

#### `iis-auditing` command examples
不足している設定を確認する:
```
./WELA.ps1 iis-auditing
```

確認プロンプトを表示してすべて設定する:
```
./WELA.ps1 iis-auditing -IisAuditAction Configure
```

IISのW3Cログだけを確認なしで設定する:
```
./WELA.ps1 iis-auditing -IisAuditAction Configure -IisAuditControl W3cLogging -Auto
```

## update-rules
#### `update-rules` command examples
WELAのSigmaルール設定ファイルを更新する:
```
./WELA.ps1 update-rules
```
