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
`iis-auditing`コマンドは、IISサーバーで**NemesIIS (CVE-2026-142748)**と**IIS2Bleed (CVE-2026-145705)**の検知、およびKumadeの**IISアクセス制御バイパス(CVE-2026-105519)**のログチェックに必要なログ設定を確認し、必要に応じて設定します。
ルールの種類によって読むログが異なります:

| ルール | 読むログ | 必要な設定 |
| --- | --- | --- |
| Hayabusa: *IIS Worker Reading ASP.NET Web Administration Page From WinSxS* (SigmaHQ #6747) | Security 4663 | ファイルシステムの成功監査と、WinSxSの`aspnet_webadmin`の`default.aspx`ファイルへのReadData監査エントリ(SACL) |
| Hayabusa: *ASP.NET Auto-Generated Machine Key Registry Access* (SigmaHQ #6750) | Security 4663 | レジストリの成功監査と、ASP.NETの`AutoGenKeys`キー、およびユーザープロファイルを読み込むアプリケーションプールのプロファイル内のASP.NETキーへの値の照会/サブキーの列挙の監査エントリ |
| Kumade `sigma-scan`のNemesIISルール | IIS W3Cログ | `date`、`time`、`cs-uri-stem`、`cs-uri-query`、`sc-status`、`time-taken`、`cs(User-Agent)`。ステータスと所要時間から調査の優先順位を決めます。コード実行の有無は別の証跡で確認します。 |
| Kumade `sigma-scan`のIIS2Bleedルールと相関ルール | IIS W3Cログ | `date`、`time`、`c-ip`、`cs-uri-stem`、`sc-status`、`sc-substatus`、`sc-win32-status`と、すべてのリクエストの記録(相関ルールは同じクライアントからの404と、その後の206を組み合わせます) |
| Kumade `sigma-scan`のCVE-2026-105519ルールと相関ルール | IIS W3Cログ | `date`、`time`、`c-ip`、`cs-uri-stem`、`cs-uri-query`、`sc-status`、`cs-username`。クエリは他の攻撃の兆候を除外するために使います。ユーザー名が `-` でも、アプリケーション側では認証済みの可能性があります。 |

**中央集中型 W3C ログ**では、異なるサイトのリクエストを誤って関連付けないよう、両方の相関ルールで `SiteName`（`s-sitename`）も必須です。サイト別のログは `W3SVC<n>` フォルダーでサイトを識別できます。どちらの形式でも、疑わしいリクエストを調べるために `cs-method` を記録します。

管理者として実行してください。既定のアクション`Audit`は読み取り専用で、各設定の状態とルールごとに不足している条件を表示します。IISのWebサービス(`W3SVC`)が未インストールの場合、`Audit`と`Configure`では`[N/A]`と表示し、システム全体の監査ポリシーを変更しません。サービスが停止していてもインストール済みなら確認対象です。IISがインストール済みで`appcmd.exe`を利用できない場合は、`[UNKNOWN]`と表示して設定変更前に終了します。

`-IisAuditAction Configure`では変更予定を一覧表示し、`-Auto`を指定しない限り実行前に確認します。`-IisAuditControl`を省略すると3グループすべてが対象です。対象を絞るには`-IisAuditControl AuditPolicy,Sacl`のようにグループ名を指定してください。グループ名が空の場合や未対応の引数がある場合は、ホストの確認前に終了します。`-WhatIf`は使用できません。設定の確認には`Audit`を使用してください。

- `AuditPolicy`: レガシーのカテゴリ監査ポリシーがサブカテゴリ監査ポリシーを上書きしないように`SCENoApplyLegacyAuditPolicy=1`を設定し、*ファイルシステム*と*レジストリ*の**成功**監査を有効にします。失敗監査は変更しません。各サブカテゴリの変更直前に優先設定を再確認し、サブカテゴリの設定が優先されることを確認できなければ、以降のポリシー変更を中止します。
- `Sacl`: **既存の**`AutoGenKeys`キー(とそのサブキー)と、WinSxSの`aspnet_webadmin`の`default.aspx`ファイルに、`Everyone`の成功監査エントリを1つ追加します。書き込むのはSACLだけなので、TrustedInstallerが所有するWinSxSのファイルでも、所有者、DACL、既存の監査エントリはそのまま残ります。存在しないキーやファイルは作成せず、IISがないホストには監査エントリを追加しません。`AutoGenKeys`はASP.NETがアプリケーションプールを初めて起動した後に作成されるため、最初のASP.NETアプリケーションが動いた後にもう一度実行してください。

  [`loadUserProfile`](https://learn.microsoft.com/ja-jp/iis/configuration/system.applicationhost/applicationpools/add/processmodel/)が有効な場合、ASP.NETは`HKU\<アカウントのSID>\Software\Microsoft\ASP.NET\<バージョン>`にマシンキーを保存することがあります。従来のASP.NETのキーを確認する際は、**マネージド コードなし**（`managedRuntimeVersion`が空文字列）のプールを除外します。この設定のプールがアイドル状態でプロファイルが読み込まれていなくても、監査を妨げません。同じアカウントを.NET Frameworkのプールでも使用している場合は確認対象になります。カスタムアカウントや組み込みサービスアカウントを含め、SIDごとに1回だけ確認します。`HKLM`に以前のキーが残っていても、プロファイルを確認します。バージョン別のサブキーに`AutoGenKeyV4`などの値名があれば、既存の親キー`Software\Microsoft\ASP.NET`とそのサブキーを監査対象にします。マシンキーの値そのものは読み取りません。

  WELAはハイブを読み込みません。既存のプロファイルが`[NOT LOADED]`と表示された場合は、対象プールのASP.NETページにアクセスし、プールが稼働している間にもう一度実行してください。設定済みの監査エントリはアンロード後も残ります。アカウントを特定できない場合やプロファイルを読み取れない場合は`[UNKNOWN]`と表示し、他の対象の確認を続けます。プロファイルがまだ作成されていない場合は、監査するキーもありません。
- `W3cLogging`: `appcmd.exe`を使い、サイトの既定値(セントラルW3Cモードの場合はセントラルW3Cログ)と、独自のログ設定を持つサイトに不足しているフィールドを追加し、W3C形式でファイルに書き出すようにします。また、サーバーと、それを上書きしているアプリケーションに`dontLog=false`と`selectiveLogging=LogAll`を設定します。既存のフィールドの順序は変わりません。

継承された有効な監査エントリも判定に含めます。条件付きのエントリだけでは全員を監査できると判断しません。レジストリの場合はキー自体とすべての階層のサブキーを監査できる必要があります。リクエストの記録については、サーバー側の設定後に各アプリケーションを再確認し、親の設定を継承している場合は個別の設定を追加しません。

### 設定を変更する前に

まず`Audit`で各アプリケーションに実際に適用されている設定を確認してください。管理者として起動したターミナルから`powershell.exe -NoProfile -File .\WELA.ps1 iis-auditing`を実行すると、監査エントリの読み取りに必要な権限を有効にする範囲を、そのPowerShellプロセスに限定できます。

- グループポリシーの設定とセキュリティログの容量を確認してください。監査ポリシーの優先設定はコンピューター全体に影響します。成功監査を有効にすると、既に監査エントリが設定されている他のファイルやレジストリキーへのアクセスも記録される場合があります。
- すべてのリクエストをW3C形式で記録する前に、ディスクの空き容量、ログの保存期間、アクセス権、ログ解析ツールへの影響を確認してください。URLのクエリ文字列には機密情報が含まれる場合があります。
- IISの復元が必要になる場合に備えてメンテナンス時間を確保してください。WELAの実行中は、他のツールや管理者による設定変更を避けてください。

### バックアップと復元

`Configure`は実行の確認後、**最初の設定変更の前に**元の設定を保存して検証します。`-Auto`を指定した場合も同じです。検証に失敗した場合は設定を変更しません。`Audit`の実行時、確認時にキャンセルした場合、変更予定がない場合はバックアップを作成しません。バックアップは実行したサーバー内に保存されます。画面に表示されるバックアップIDと復元コマンドを控えてください。

| 対象 | 復元内容 |
| --- | --- |
| `AuditPolicy` | ファイルシステムとレジストリの成功監査、および監査ポリシーの優先設定を元に戻します。元のレジストリ値が存在しなかった場合は未設定に戻します。失敗監査や他のサブカテゴリは変更しません。 |
| `Sacl` | 変更したファイルとレジストリキーの監査エントリを元に戻します。所有者やアクセス許可は維持されます。 |
| `W3cLogging` | 同じIDのAppCmdバックアップを使います。**[復元時にIISが停止](https://learn.microsoft.com/ja-jp/iis/get-started/getting-started-with-iis/getting-started-with-appcmdexe)**し、ログ設定以外も含めてサーバー全体のIIS構成が元に戻ります。 |

元のサーバーで64ビットのPowerShellを管理者として起動します。まずIDの一覧を表示し、例のIDを、取り消したい実行時に表示されたIDに置き換えてください。

```powershell
.\WELA.ps1 iis-auditing -IisAuditAction ListBackups
$id = 'WELA-20261213-090000-0123456789ab'
.\WELA.ps1 iis-auditing -IisAuditAction Restore -IisAuditBackup $id
```

復元する項目を確認してから`y`を入力してください。Enterだけを押すとキャンセルします。`-Auto`を指定すると確認を省略します。IISを停止せずに**Windowsの監査設定だけ**を戻す場合は、代わりに次のコマンドを使います。

```powershell
.\WELA.ps1 iis-auditing -IisAuditAction Restore -IisAuditBackup $id -IisAuditControl AuditPolicy,Sacl
```

復元前に、選択した各項目の現在の値を、変更前と変更後の値に照らして確認します。元に戻っている項目はスキップします。どちらの値とも一致しない場合は、他の管理者やグループポリシーによる変更を確認してください。影響を受けていないグループだけを選んで復元することもできます。コンピューター側の設定だけを復元する場合、ユーザープロファイルは確認しません。プロファイル内の監査エントリを復元するには、同じSIDのハイブが読み込まれ、元のASP.NET親キーが存在する必要があります。子キーの値がなくなっていても復元できます。対象プロファイルが未読み込みの場合は何も変更せずに終了します。対象プールのページにアクセスしてから再実行してください。AppCmdがIISを再起動するとプロファイルがアンロードされることがあるため、プロファイル内の監査エントリを先に復元します。IISを復元したらサービスとサイトの動作を確認し、`Audit`で不足しているログ設定を再確認してください。

**復元できる範囲**は対象の設定に限られます。Webサイトのコンテンツ、イベントログ、グループポリシーオブジェクトは含みません。ローカルのAppCmdバックアップで保護できない共有構成や、対象のログ設定を外部ファイルに保存している環境では、IISの設定変更を拒否します。エラーが発生しても適用済みの変更は自動で元に戻りません。変更後の記録を保存する前に処理が中断した場合は、対話モードでWindowsの対象グループを選び、変更計画と一致する設定だけを復元してください。IISを手動で復元する場合は事前にIIS管理者が該当するAppCmdバックアップを確認してください。

`%ProgramData%\WELA-IisAuditing`内の`.before`と`.after`はセットで保管してください。WindowsのDPAPIをコンピューター単位で使用し、ディレクトリへのアクセスをAdministratorsとSYSTEMに制限しています。IISの設定を変更した場合は`%SystemRoot%\System32\inetsrv\backup`内の同じIDのバックアップも、動作確認が完了するまで保管してください。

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
- マシンキーをユーザープロファイルに保存しているアプリケーションプールのプロファイルが読み込まれていない。

サーバー、サイト、アプリケーションの設定を確認します。[URL単位のログ設定](https://learn.microsoft.com/ja-jp/iis/configuration/system.webserver/httplogging/)は別途確認してください。各設定の書き込み前後に値を確認し、最後に選択したグループを再検証します。

| アクション | 終了コード `0` | 終了コード `1` |
| --- | --- | --- |
| `Audit` | 確認が完了した。`[MISSING]`は見直すべき設定を示す。 | 設定がブロックされている、状態が不明、または読み取れない。 |
| `Configure` | 検証に成功した、変更が不要だった、またはユーザーが変更を見送った。 | 選択したグループにブロックされた設定や変更失敗がある、または変更後も要件を満たしていない。 |
| `ListBackups` | ローカルのバックアップIDを一覧表示した。 | 保存先を読み取れない、または安全性を確認できない。 |
| `Restore` | 対象の設定を復元した、既に元の状態だった、または復元を見送った。 | バックアップの検証、設定の確認、または復元に失敗した。 |

IIS未インストール時、`Audit`と`Configure`の終了コードは`0`です。引数が無効な場合の終了コードは`1`です。

**`[READY]`はログを記録する前提条件が整ったことを示します。** レジストリの読み取りを確認するには、Security 4663で`ObjectType`が`Key`であり、`AccessList`に`%%4432`（値の照会）または`%%4435`（サブキーの列挙）が含まれるかを確認します。レジストリキーは記録されますが、読み取った値の名前は記録されません。プロファイル内のキーでは、`ObjectName`が`\REGISTRY\USER\<SID>\Software\Microsoft\ASP.NET\4.0.30319.0`のようになります。`ObjectName`に`AutoGenKey`が含まれることを条件とするHayabusaルールは、このイベントに一致しません。検知を検証する際は、イベントのパスとプロセスも確認してください。WinSxSのファイルの監査エントリはWindowsが.NETコンポーネントを更新したときに置き換えられることがあるため、更新後に`iis-auditing`をもう一度実行してください。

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
