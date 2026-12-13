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

管理者として実行してください。既定のアクション`Audit`は読み取り専用で、各設定の状態とルールごとに不足している条件を表示します。IISのWebサービス(`W3SVC`)が未インストールの場合、どちらのアクションでも`[N/A]`と表示し、システム全体の監査ポリシーを変更しません。サービスが停止していてもインストール済みなら確認対象です。IISがインストール済みで`appcmd.exe`を利用できない場合は、`[UNKNOWN]`と表示して設定変更前に終了します。

`-IisAuditAction Configure`では変更予定を一覧表示し、`-Auto`を指定しない限り実行前に確認します。`-IisAuditControl`を省略すると3グループすべてが対象です。対象を絞るには`-IisAuditControl AuditPolicy,Sacl`のようにグループ名を指定してください。グループ名が空の場合や未対応の引数がある場合は、ホストの確認前に終了します。`-WhatIf`は使用できません。設定の確認には`Audit`を使用してください。

- `AuditPolicy`: レガシーのカテゴリ監査ポリシーがサブカテゴリ監査ポリシーを上書きしないように`SCENoApplyLegacyAuditPolicy=1`を設定し、*ファイルシステム*と*レジストリ*の**成功**監査を有効にします。失敗監査は変更しません。各サブカテゴリの変更直前に優先設定を再確認し、サブカテゴリの設定が優先されることを確認できなければ、以降のポリシー変更を中止します。
- `Sacl`: **既存の**`AutoGenKeys`キー(とそのサブキー)と、WinSxSの`aspnet_webadmin`の`default.aspx`ファイルに、`Everyone`の成功監査エントリを1つ追加します。書き込むのはSACLだけなので、TrustedInstallerが所有するWinSxSのファイルでも、所有者、DACL、既存の監査エントリはそのまま残ります。存在しないキーやファイルは作成せず、IISがないホストには監査エントリを追加しません。`AutoGenKeys`はASP.NETがアプリケーションプールを初めて起動した後に作成されるため、最初のASP.NETアプリケーションが動いた後にもう一度実行してください。
- `W3cLogging`: `appcmd.exe`を使い、サイトの既定値(セントラルW3Cモードの場合はセントラルW3Cログ)と、独自のログ設定を持つサイトに不足しているフィールドを追加し、W3C形式でファイルに書き出すようにします。また、サーバーと、それを上書きしているアプリケーションに`dontLog=false`と`selectiveLogging=LogAll`を設定します。既存のフィールドの順序は変わりません。最初のIISの変更の前に`WELA-<タイムスタンプ>`という名前のIIS構成バックアップを作成し、復元方法(`appcmd restore backup <名前>`)を表示します。

継承された有効な監査エントリも判定に含めます。条件付きのエントリだけでは全員を監査できると判断しません。レジストリの場合はキー自体とすべての階層のサブキーを監査できる必要があります。リクエストの記録については、サーバー側の設定後に各アプリケーションを再確認し、親の設定を継承している場合は個別の設定を追加しません。

### 設定を変更する前に

まず`Audit`で各アプリケーションに実際に適用されている設定を確認してください。管理者として起動したターミナルから`powershell.exe -NoProfile -File .\WELA.ps1 iis-auditing`を実行すると、監査エントリの読み取りに必要な権限を有効にする範囲を、そのPowerShellプロセスに限定できます。

- グループポリシーの設定とセキュリティログの容量を確認してください。監査ポリシーの優先設定はコンピューター全体に影響します。成功監査を有効にすると、既に監査エントリが設定されている他のファイルやレジストリキーへのアクセスも記録される場合があります。
- すべてのリクエストをW3C形式で記録する前に、ディスクの空き容量、ログの保存期間、アクセス権、ログ解析ツールへの影響を確認してください。URLのクエリ文字列には機密情報が含まれる場合があります。
- 変更前のWindows監査ポリシーとSACLは別途記録してください。IISのバックアップ対象はIISの構成のみです。途中でエラーが発生しても、既に適用した変更は残ることがあります。[バックアップを復元](https://learn.microsoft.com/ja-jp/iis/get-started/getting-started-with-iis/getting-started-with-appcmdexe)するとIISが停止し、バックアップ後に行った他の変更も含め、サーバー全体のIIS構成が元に戻ります。

### アプリケーションの再確認と結果

`Configure`では、再確認が必要なアプリケーションをまとめて表示します。変更対象がアプリケーション設定のみの場合でも、`-Auto`を指定しない限り実行前に確認します。親の設定を変更した後に各アプリケーションを再確認し、失敗した場合はアプリケーション名と理由を個別に表示します。以下は25件が再確認の対象になった場合の出力例です。

```text
Application request logging:
  Applications checked: 25
  No local change needed: 22
  Application overrides corrected: 3
  Failed: 0
```

この集計の対象は再確認したアプリケーションです。この例では22件が再確認時点で要件を満たしていたため、個別の設定は変更していません。再確認の結果だけでは、親からの継承によって要件を満たしたかどうかは断定できません。

次の状態は`[BLOCKED]`として報告し、管理者に対応を委ねます。

- IISの**HTTPログ**の役割サービス(`HttpLoggingModule`)がインストールされていない、または有効になっていない。これがないとIISはサイトのログを一切書きません。`Install-WindowsFeature Web-Http-Logging`またはDISMの`IIS-HttpLogging`機能でインストールしてください。たとえば、GitHubのホステッドWindowsイメージにはこれが含まれていないIISが入っています。
- 個別のアプリケーションで`HttpLoggingModule`が無効になっている。該当するアプリケーションの`system.webServer/modules`を確認してください。
- W3Cのテキストログを書かないセントラル**バイナリ**ログ。`centralLogFileMode`を変更するとすべてのサイトのログの書き出し先が変わるため、意図して変更してください。

サーバー、サイト、アプリケーションの設定を確認します。[URL単位のログ設定](https://learn.microsoft.com/ja-jp/iis/configuration/system.webserver/httplogging/)は別途確認してください。各設定の書き込み前後に値を確認し、最後に選択したグループを再検証します。

| アクション | 終了コード `0` | 終了コード `1` |
| --- | --- | --- |
| `Audit` | 確認が完了した。`[MISSING]`は見直すべき設定を示す。 | 設定がブロックされている、状態が不明、または読み取れない。 |
| `Configure` | 検証に成功した、変更が不要だった、またはユーザーが変更を見送った。 | 選択したグループにブロックされた設定や変更失敗がある、または変更後も要件を満たしていない。 |

どちらのアクションでも、IIS未インストール時の終了コードは`0`です。引数が無効な場合や、IISホストで`appcmd.exe`が利用できない場合は`1`です。

Security 4663にはキーは記録されますが、どの値を読んだかは記録されません。また、Hayabusaのルールが対象とするのは`w3wp.exe`、`powershell.exe`、`pwsh.exe`、`reg.exe`だけです。これらの設定はイベントやログ行が記録されるための前提条件であり、ルールが実際に一致することを保証するものではありません。WinSxSのファイルの監査エントリはWindowsが.NETコンポーネントを更新したときに置き換えられることがあるため、更新後に`iis-auditing`をもう一度実行してください。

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
