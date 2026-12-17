# コマンド使用例
## audit-settings
`audit-settings`コマンドは、Windowsイベントログ監査ポリシー設定を評価し、[Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings)、[Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)、[Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)の推奨設定と比較します。
`RuleCount`はカテゴリに関連付けられたルール数、`UsableRuleCount`はそのサブカテゴリで現在利用可能なルール数です。イベント4663はファイルシステムの監査でも記録されますが、レジストリへのアクセスを検知するルールはレジストリにのみ加算します。カテゴリの合計では同じルールIDを一度だけ数えます。セキュリティログのオブジェクトアクセスに関するルールは、`UsableRules.csv`と`UnusableRules.csv`の`SourceStatus`、`SaclStatus`、`SaclReason`で確認できます。対応範囲に制約があっても、実在する対象を1件以上確認し、未確認の対象が0件なら利用可能として集計します。別の検知条件が有効な場合も集計に含めます。`PolicyOnly`のルールには従来の監査サブカテゴリの判定を使います。非推奨・未対応のルールは除外します。`-Debug`では保存したポリシーを使い、実機のSACLは確認不能とします。理想状態のNavigatorレイヤーはポリシーに基づく試算です。

CSVを使う前に終了コードを確認してください。`security_rules.json`を読み込めなかった場合、`audit-settings`は終了コード`1`を返します。以前の実行で作成したCSVが残っていることがあります。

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

送信NTLMトラフィック（`RestrictSendingNTLMTraffic`）は`1`（**すべて監査**）に設定します。リモートサーバーへのNTLM認証をブロックせずに、`Microsoft-Windows-NTLM/Operational`ログに記録します。WELA 3.0.0以前は誤ってこの値を`2`（**すべて拒否**）に設定しており、リモートサーバーへのNTLM認証がブロックされていました。すべて拒否は意図的なポリシーの場合もあるため、`configure`は既存の`2`を自動では変更しません。`-Auto`ではそのまま残して変更用のコマンドを表示し、対話モードでは変更前に確認します（既定は「いいえ」）。以前のWELAで設定した端末を監査に戻すには、次のコマンドを実行します。

```powershell
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -Name RestrictSendingNTLMTraffic -Value 1 -Type DWord
```

受信NTLMトラフィックの監査（`AuditReceivingNTLMTraffic`）は`2`（**すべてのアカウントについて監査を有効にする**）に設定します。

WELAは書き込み直前に送信NTLMの設定を再確認します。設定が変わっていた場合は、グループポリシーを確認してから再実行してください。送信NTLMの設定の読み取り、書き込み、検証に失敗した場合の終了コードは`1`です。`configure`は`-WhatIf`に対応していないため、このオプションを指定すると設定を変更する前に終了します。

### 現在の設定をバックアップする

64ビット版PowerShellを管理者として起動します。次の2つのコマンドで、Windowsの設定を変更せずに、手動バックアップを作成して端末内のバックアップIDを一覧表示できます。

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

`configure`で適用できるベースラインは`YamatoSecurity`のみです。推奨設定の確認と適用は別途、次のコマンドで行います。

```powershell
.\WELA.ps1 configure -Baseline YamatoSecurity
```

変更する項目を選ぶと、WELAは**最初の書き込み前に**変更対象の設定をまとめてバックアップし、内容を検証します。`-Auto`で確認を省略した場合も同様です。変更後は設定を読み直し、反映されていない場合はエラーを表示します。変更がない場合やすべての変更を取り消した場合、自動バックアップは作成されません。

**適用前に影響を確認してください。** ローカル認証局の監査フィルターを変更すると、稼働中の証明書サービスを再起動します。`-Auto`の使用前にこれらの設定を確認してください。

### ベースラインの設定を復元する

設定を変更した端末で、`configure`が表示した`WELA-CONFIG-…`のIDを正確に入力します。復元予定の内容を確認し、復元する場合は`y`を入力します。Enterキーのみを押すと中止します。復元前にも自動でバックアップを作成して検証するため、復元を取り消すこともできます。

```powershell
$id = Read-Host 'WELA-CONFIGのバックアップIDを入力'
.\WELA.ps1 configure -Action Restore -Backup $id
```

一部の設定だけを復元するには、`-Control`で対象グループを指定します。推奨設定を適用する場合や手動バックアップを作成する場合にも同じグループを指定できます。

```powershell
.\WELA.ps1 configure -Action Restore -Backup $id -Control EventLogs,AuditPolicy
```

| グループ | 対象の設定 |
| --- | --- |
| `EventLogs` | ログの最大サイズと、WELAが有効にするチャネルの有効・無効の状態 |
| `Registry` | PowerShellのログ、コマンドラインの監査、NTLMポリシー、該当する端末のLDAP診断設定 |
| `AuditPolicy` | ベースラインに含まれる34個の監査サブカテゴリの成功監査・失敗監査 |
| `ADCS` | ローカル認証局がある場合、その認証局の`AuditFilter` |

- **自動バックアップ**では、WELAが変更を試みた設定を復元します。その後の変更と競合する場合は書き込み前に中止します。グループポリシーなどを確認するか、影響のないグループだけを復元してください。処理が中断された場合は対話形式での確認が必要です。
- **手動バックアップ**には、指定範囲のうち読み取りと復元が可能な設定を保存します。推奨値と一致する設定も対象です。復元時にはその後の変更も上書きされるため、復元予定の内容を確認してください。
- 復元できない型のレジストリ値は変更しません。除外された項目は実行時に表示され、件数は `-Action ListBackups` でも確認できます。読み取れない設定がある場合は、残りの処理を終えてから終了コード `1` を返します。復元時は、書き込み前に選択した全項目を検証します。
- イベントログの最大サイズはバイト単位で保存します。推奨値が変わった場合も、自動バックアップからの復元では、元の実行時に書き込んだ値と現在の値を比較します。
- レジストリ値は元の型で復元し、元々存在しなかった値だけを削除します。キーや他の値は残します。バックアップにはイベントの記録は含まれません。ログの最大サイズを小さくする場合は、事前に必要なイベントをエクスポートしてください。
- `%ProgramData%\WELA-Configure`内の`.before`ファイルと、対応する`.after`ファイルがある場合は両方を保存してください。バックアップはコンピューター単位のDPAPIで保護され、ディレクトリへのアクセスはAdministratorsとSYSTEMに限定されます。`configure-iis`と`configure-sacl`のバックアップは別管理です。監査ポリシーを復元する前に、他のコマンドと共通の設定を確認してください。

## audit-sacl

**設定の前後に実行**し、必要なイベントが記録される条件を確認します。システムアクセス制御リスト（SACL）は、どのオブジェクトに対するどの操作を監査するかを定めます。たとえば、レジストリの監査を有効にしても、対象キーに値の変更を監査するエントリがなければ、その変更は記録されません。

管理者権限で64ビット版のPowerShellを起動します。1行目は結果を画面に表示し、2行目はWELAのフォルダーに2つのCSVを保存します。監査ポリシーやSACLの変更、ブラウザーファイルの内容の読み取り、オフラインのユーザーハイブの読み込みは行いません。

```powershell
.\WELA.ps1 audit-sacl
.\WELA.ps1 audit-sacl -OutType csv
Import-Csv .\WELA-Sacl-Rules.csv | Where-Object SaclStatus -ne Ready |
    Select-Object Title, SaclStatus, SaclReason
```

- `WELA-Sacl-Targets.csv`には対象オブジェクト、必要な権限、成功・失敗の監査マスク、成功監査の設定を出力します。`Missing`は監査エントリの不足、`Absent`は対象が存在しない状態、`Offline`はユーザーハイブが読み込まれていない状態、`Unknown`は確認できなかった状態です。ローカルフォルダーの消失を確認できた古いプロファイル登録は除外します。アクセスできないフォルダーや未読み込みのハイブは確認対象に残します。ひな型であるDefaultプロファイルは判定に含めません。
- `WELA-Sacl-Rules.csv`には各ルールの対象、必要な権限、制約を出力します。`PolicyGuid`は確認済みのアクセスまたは代替イベントに対応する監査サブカテゴリのGUIDです。`Ready`は該当サブカテゴリの成功監査と、実在する対象の監査起点に必要な`Everyone`のエントリを確認できた状態です。`Partial`は対象の一部だけを確認できた場合や、ルールとの対応付けに制約がある場合です。`Verified`、`Unverified`、`SaclReason`を確認してください。例えば自動起動キーの監視範囲に制約があっても、実在する監査起点をすべて確認できれば`UsableRules.csv`に含めます。未読み込みのユーザーハイブが残っていれば除外します。`PolicyOnly`はファイルやレジストリのSACLを必要としないLSASS、SCM、ISO関連の確認済みルールです。`PolicyDisabled`には失敗のみの監査も含みます。`ManualReview`は不特定のパスなど個別の確認が必要なルール、`Unmapped`は新規またはメタデータが変わったルールです。`Alternative`はSecurity 5145など、別の条件で検知できることを示します。
- フォルダーとファイルへの継承は個別に確認します。継承を保護した子オブジェクト、アプリケーションのバージョン、フォルダーリダイレクト、ユーザー別ポリシー、実際のイベントのフィールドなどにより検知できない場合があります。無害な操作を行い、セキュリティログに想定したイベントが記録されることを確認してください。たとえば[4657](https://learn.microsoft.com/ja-jp/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657)では`SetValue`が重要です。サービスの読み取りを検知する[4663](https://learn.microsoft.com/ja-jp/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)のルールは`ReadPermissions`（`READ_CONTROL`）を必要とします。
- 監査エントリが不足していても確認が完了すれば終了コードは0です。確認できない対象や引数の誤りがあると1になります。過去のCSVと取り違えないように画面のメッセージを確認し、パスやユーザー識別子を含むレポートは安全に管理してください。

`config/audit_sacl_rules.csv`には[確認済みのHayabusaルール](https://github.com/Yamato-Security/hayabusa-rules/tree/3616c6d2f84de96136e32c019025d62f8c1ff81b)との対応を記録しています。保守担当者はPyYAMLを用意し、`python3 tools/check_sacl_rules.py /path/to/hayabusa-rules`で同じIDの検知条件の変更も確認できます。更新前に対象パス、アクセスマスク、条件を確認してください。監査するWindows端末にPythonは不要です。

## configure-sacl
`configure-sacl`は、ファイルシステム、レジストリ、ハンドル操作の成功・失敗監査を有効にし、対象のキーとファイルに`Everyone`の監査エントリを追加します。既存の監査エントリも有効になるため、対象リスト以外のイベントが増える場合があります。

対象は`config/audit_sacl_targets.json`に定義されています(`update-rules`で最新のリストをダウンロードできます):

| セクション | 対象 | オブジェクトが存在しない場合 |
| --- | --- | --- |
| `registry` | HKLMのキー | キーを作成し、後からの書き込みも監査されるようにします |
| `registry_existing` | HKLMのキー | スキップします |
| `user_registry` | 各ユーザーのハイブとDefaultプロファイル | キーを作成します |
| `user_registry_existing` | 各ユーザーのハイブとDefaultプロファイル | スキップします |
| `files` | マシン全体のファイルとフォルダー | スキップします |
| `user_files` | 各ユーザープロファイル内のパス | スキップします |
| `noisy` | イベント量が多くなる可能性があるキーとユーザー別ファイル（任意） | スキップします |
| `audit_only` | 直接設定された監査権限と継承された監査権限を確認するサービス配下のキー | このセクションでは設定を変更しません |

`*_existing`セクションのキーは作成しません。空のキーでもWindowsの動作が変わったり、他の検知ルールが反応したりするキーがあるためです。たとえば`Control\MiniNt`キーがあるとWindowsはコンピューターをWindows PEとして扱い、イベントログの記録が止まります。また、`Windows Error Reporting\LocalDumps`キーがあるとすべてのプロセスのクラッシュダンプが有効になります。古いバージョンのWELAはこれらのセクションを読まないため、更新された設定ファイルでも無視されます。

`"propagation": "NoPropagateInherit"`を指定したエントリは、そのキーと直下のサブキーだけを対象にします。WELAはこれを`HKLM\SYSTEM\CurrentControlSet\Control`に使用し、`Control`ツリー全体を監査せずに、`SafeBoot\AlternateShell`、`Terminal Server\fDenyTSConnections`、後から作成された`MiniNt`キーなどの値の変更を記録します。`Services`にも使用し、新しいサービスの作成と、各サービスキーの`ImagePath`や`Start`などの値の変更を記録します。サービスの`Performance`と`Config`サブキーは、svchostが常に書き込み権限で開くため対象外です。

レジストリで`*`を展開するのは`Services\*\Parameters`、`Services\*\NetworkProvider`、`Services\*\Instances`、`Services\*\Parameters\Instances`のサービス名だけです。後者2つは[ミニフィルターの新旧の配置](https://learn.microsoft.com/ja-jp/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver)に対応し、ドライバーの高度の変更を監査します。`Services\null\Instance`も対象です。既存のインスタンスキーに継承可能な`SetValue`監査を設定し、その設定を確認してから従来のツリー全体の監査を解除します。存在しないサービスキーは作成しません。`SOFTWARE\Classes\*\ShellEx`の`*`は文字どおり`*`という名前のキーです。

サービスの監査結果は、新規追加、設定済み、対象なし、保護対象、失敗の件数に分けて表示します。通常の`configure-sacl`実行時にWindowsがレジストリキーの監査設定の書き込みを拒否した場合、WELAは警告を表示し、そのキーをスキップします。`audit-sacl`で実際の監査範囲を確認してください。読み取り、バックアップ、書き込み後の検証に失敗した場合はエラーになります。

`-MigrateServiceAuditing`を指定した場合、サービスキーへの書き込みを拒否されると移行を中止します。例外は`WdFilter\Parameters`、`WdNisSvc\Parameters`、`WdFilter\Instances`の3つで、親キーの旧監査エントリを削除しても継承された監査範囲が失われないことを確認できた場合に限り、移行を続行します。

読み取り専用の監査では書き込みの可否をテストしません。既定のサービス監査対象のうち、上記3つのDefenderキーが読み取り可能で必要な監査エントリがなく、保護すべき継承エントリもない場合は`ProtectedScope`に分類します。これらのキーは確認済み件数に含めません。残りの対象を1件以上確認でき、設定の不足や読み取りエラーがなければ`Ready`と判定します。除外したキーは`SaclReason`で確認してください。サービスをインストールした後は、新しいサブキーも対象に含めるため`configure-sacl`を再実行してください。

`WinSock2\Parameters`の`AutodialDLL`値の変更と、WinSockのプロトコルカタログおよび名前空間カタログの変更は別々に確認します。既定では`Parameters`直下の値の変更を監査します。イベントが大量に発生するカタログ配下は対象外なので、カタログを監視するルールの判定が`Missing`になる場合があります。

### 旧バージョンのサービス監査設定を移行する

旧バージョンでは、`Services`と`WinSock2\Parameters`配下のすべてのキーを監査していた場合があります。`-Auto`を含む通常の実行では既存の監査エントリを残します。`registry`にある2つの`legacy_only`エントリは、旧バージョンで設定ファイルだけを更新したときに監査対象が減らないようにするためのものです。現行版ではこの2つを無視します。スクリプトと設定ファイルを一緒に更新してください。

重複する監査エントリがあっても通常実行では警告を表示して設定を残します。明示的に移行を指定した場合は、同一の候補が複数あると処理を中止します。\n\n**移行前に既存の監査エントリを確認してください。** 監査エントリ自体には、誰が設定したかを示す情報がありません。管理者が同じ設定を追加した可能性があります。広い範囲を意図的に監査している場合や設定の経緯が不明な場合は、既存の設定を維持してください。移行する場合は、現在のSACLをバックアップし、管理者権限でPowerShellを開いて次のコマンドを実行します。

```powershell
.\WELA.ps1 configure-sacl -MigrateServiceAuditing
.\WELA.ps1 audit-sacl -OutType csv
```

WELAは新しい監査設定を検証してから、旧バージョンと完全に一致する`Everyone`の明示的な成功・失敗監査エントリだけを置き換えます。新しい設定を確認できない場合は、既存のエントリを残します。削除の途中で失敗した場合は、以前の監査設定の復元を試みます。他の端末に展開する前に、エラーメッセージと`WELA-Sacl-Targets.csv`、`WELA-Sacl-Rules.csv`を確認してください。

グループポリシーが変更された設定を適用したときや、ソフトウェア、プリンタードライバー、証明書をインストールしたときは、監査対象のキーの一部に書き込みが発生するため、4657イベントがまとまって記録されます。

ユーザーハイブのアンロードに失敗すると、WELAは1回再試行します。再試行にも失敗した場合はマウント先を表示し、残りのプロファイルとサービスの処理を続行します。既存のサービス監査エントリは保持し、終了コードは0以外になります。表示されたハイブがマウントされたままかどうか確認してください。

`UsrClass.dat`のユーザーごとのクラス（COMやシェルのオープン処理のハイジャック）、ネットワーク共有にリダイレクトされたAppData、必須プロファイルは対象外です。

### `configure-sacl`の実行例
確認プロンプトを表示してから適用する:
```
./WELA.ps1 configure-sacl
```

確認プロンプトなしで適用する:
```
./WELA.ps1 configure-sacl -Auto
```

`-IncludeNoisy`はまず検証用端末で試してください。サービスのアクセス許可の読み取り、TaskCache、プロファイルとプライバシーの設定、ユーザーのシェルフォルダー、既存のブラウザーと従来版Teamsのファイルの読み取りを監査対象に追加します。WELAはファイルの内容を読みません。展開前にセキュリティログの増加量と保存期間を確認してください。以後、このオプションを省略しても**既存の監査エントリは削除されません**。アプリケーションのインストール、ユーザーの追加、監視対象ファイルの置き換えの後は再確認してください。バージョンによってパスが変わるASP.NETとWinSxSの対象は`configure-iis`で個別に設定します。

```powershell
.\WELA.ps1 configure-sacl -IncludeNoisy
.\WELA.ps1 audit-sacl -OutType csv
```

### ファイルとレジストリの監査設定のバックアップと復元

`audit-sacl`で現状を確認し、64ビットのPowerShellを管理者として起動して`configure-sacl`を実行します。既定では確認後に両方のグループを設定します。`-Control AuditPolicy`を指定すると監査ポリシーのみ、`-Control Sacl`を指定すると監査エントリのみが対象になります。`-IncludeNoisy`と`-MigrateServiceAuditing`は`Sacl`グループの設定時にだけ使用できます。

`-Auto`を指定した場合も、WELAは各設定を書き込む前に元の状態を同じバックアップIDで保存し、検証します。保存に失敗した場合は以後の変更を中止します。`%ProgramData%\WELA-SaclAuditing`の`.backup`ファイルと、実行時の監査対象リストを保管してください。バックアップはコンピューター単位のDPAPIで保護され、ディレクトリへのアクセスはAdministratorsとSYSTEMに限定されます。確認のみの場合、バックアップ一覧の表示時、設定をキャンセルした場合はバックアップを作成しません。

設定を変更した端末でIDを確認し、次の例のIDを復元対象のIDに置き換えてください。

```powershell
.\WELA.ps1 configure-sacl -Action ListBackups
$id = 'WELA-SACL-20261213-090000-0123456789ab'
.\WELA.ps1 configure-sacl -Action Restore -Backup $id
.\WELA.ps1 audit-sacl -OutType csv
```

- 復元対象を確認し、復元する場合は`y`を入力します。Enterだけを押すとキャンセルします。`-Auto`は確認を省略します。処理が中断して完了記録がない場合は対話形式で確認してください。
- `-Control AuditPolicy`では、ファイルシステム、レジストリ、ハンドル操作のうち変更したサブカテゴリの成功監査・失敗監査を元に戻します。
- `-Control Sacl`では、サービス監査の移行を含め、明示的に設定した監査エントリを元に戻します。親からの継承はWindowsが管理します。復元時には同じユーザーのオフラインハイブやDefaultハイブを一時的に読み込む場合があります。`audit-sacl`では読み込みません。
- 復元前に選択した対象を確認し、復元済みの項目はスキップします。削除されたファイル、キー、プロファイルや現在の監査対象リストにない項目は、警告を表示してスキップします。残りの設定を復元し、バックアップは保持します。スキップした対象がまだ存在する場合は、設定時の監査対象リストを確認してから再試行してください。
- 後から変更された設定やパスのリダイレクト、読み取りエラーがある場合は復元を中止します。表示された対象とグループポリシーの変更を確認してください。影響のないグループだけを復元することもできます。
- **設定時に作成したレジストリキーは残します。** 後から追加されたデータを削除しないためです。ファイルの内容、レジストリ値、所有者、アクセス許可は変更しません。別コマンドの`configure`やIISの設定は復元対象外です。

現在の監査ポリシーを維持したまま監査エントリのみを復元する場合は、`.\WELA.ps1 configure-sacl -Action Restore -Backup $id -Control Sacl`を実行します。

## audit-iis

```powershell
.\WELA.ps1 audit-iis
```

`audit-iis`コマンドは、IISサーバーで**NemesIIS (CVE-2026-142748)**と**IIS2Bleed (CVE-2026-145705)**の検知、およびKumadeの**IISアクセス制御バイパス(CVE-2026-105519)**のログチェックに必要なログ設定を確認します。
ルールの種類によって読むログが異なります:

| ルール | 読むログ | 必要な設定 |
| --- | --- | --- |
| Hayabusa: *IIS Worker Reading ASP.NET Web Administration Page From WinSxS* (SigmaHQ #6747) | Security 4663 | ファイルシステムの成功監査と、WinSxSの`aspnet_webadmin`の`default.aspx`ファイルへのReadData監査エントリ(SACL) |
| Hayabusa: *ASP.NET Auto-Generated Machine Key Registry Access* (SigmaHQ #6750) | Security 4663 | レジストリの成功監査と、ASP.NETの`AutoGenKeys`キー、およびユーザープロファイルを読み込むアプリケーションプールのプロファイル内のASP.NETキーへの値の照会/サブキーの列挙の監査エントリ |
| Kumade `sigma-scan`のNemesIISルール | IIS W3Cログ | `date`、`time`、`cs-uri-stem`、`cs-uri-query`、`sc-status`、`time-taken`、`cs(User-Agent)`。ステータスと所要時間から調査の優先順位を決めます。コード実行の有無は別の証跡で確認します。 |
| Kumade `sigma-scan`のIIS2Bleedルールと相関ルール | IIS W3Cログ | `date`、`time`、`c-ip`、`cs-uri-stem`、`sc-status`、`sc-substatus`、`sc-win32-status`と、すべてのリクエストの記録(相関ルールは同じクライアントからの404と、その後の206を組み合わせます) |
| Kumade `sigma-scan`のCVE-2026-105519ルールと相関ルール | IIS W3Cログ | `date`、`time`、`c-ip`、`cs-uri-stem`、`cs-uri-query`、`sc-status`、`cs-username`。クエリは他の攻撃の兆候を除外するために使います。ユーザー名が `-` でも、アプリケーション側では認証済みの可能性があります。 |

**中央集中型 W3C ログ**では、異なるサイトのリクエストを誤って関連付けないよう、両方の相関ルールで `SiteName`（`s-sitename`）も必須です。サイト別のログは `W3SVC<n>` フォルダーでサイトを識別できます。どちらの形式でも、疑わしいリクエストを調べるために `cs-method` を記録します。

### 調査に役立つ推奨ログ

`audit-iis`は、侵害されたWebサーバーを調査する際に役立つログ設定も確認し、検知ルールの後にある**Recommended logging for investigations (DFIR)**セクションに表示します。これらの設定を読む検知ルールはないため、ルールの`[READY]`の判定には影響しません。IISが記録していなかった情報の多くは、後から復元できません。

| 設定 | 理由 |
| --- | --- |
| カスタムフィールド`X-Forwarded-For`(リクエストヘッダー) | `c-ip`がプロキシのアドレスの場合、接続元を調べる手掛かりになります。クライアントも任意の値を送信できるため、信頼できるプロキシが追加したアドレスだけを判断に使います。 |
| `sc-bytes`、`cs-bytes` | データ量から、情報の持ち出し、大きなアップロード、Webシェルの書き込みを把握できます。 |
| `cs-host` | 共有のバインドで狙われた仮想ホストや、Hostヘッダーを悪用した攻撃を確認できます。 |
| `s-ip`、`s-port` | 複数のアドレスや通常と異なるポートを使うサーバーで、どのバインドにアクセスがあったかを確認できます。 |
| `cs(Referer)` | 画面遷移をたどれます。Webシェルへのリクエストには通常、参照元がありません。 |
| `cs-version` | HTTPのバージョンで、クライアントを識別する弱い手がかりになります。 |
| `s-computername` | 複数のサーバーのログをまとめた後でも、どのサーバーのログかを識別できます。 |
| `logTargetW3C`への`ETW`の追加と、`Microsoft-IIS-Logging/Logs`イベントログの有効化 | すべてのリクエストの記録をイベントログにも残します。ログファイルが削除されても残り、Windowsイベント転送で転送できます。 |
| `Microsoft-IIS-Configuration/Operational`イベントログの有効化 | ネイティブモジュールやハンドラーの追加など、IISの構成変更を記録します。これはIISサーバーへのアクセスを維持するためによく使われる手口です。 |

出力ではIISのフィールド名(`BytesSent`、`BytesRecv`、`Host`、`ServerIP`、`ServerPort`、`Referer`、`ProtocolVersion`、`ComputerName`)を使います。両方のイベントログが有効で、最大サイズが128 MB以上であることを確認します。これはWELAのベースラインが他の操作ログに使うサイズです。`X-Forwarded-For`ヘッダーまたはサーバー変数`HTTP_X_FORWARDED_FOR`を記録するカスタムフィールドが既にあれば、名前に関係なく設定済みとみなします。

- カスタムフィールドとETWへの出力にはIIS 8.5以降が必要です。セントラルW3Cログはカスタムフィールドを含められず、ETWにも出力できません。これらは`[UNSUPPORTED]`と表示し、エラーにはしません。サイト別のログはどちらにも対応していますが、WELAはセントラルログのモードを変更しません。
- ホストに登録されていないイベントログも`[UNSUPPORTED]`と表示します。
- `X-Forwarded-For`という名前のカスタムフィールドが別の情報源を記録している場合、別名のフィールドに正しいヘッダーが記録されていても`[BLOCKED]`と表示します。どちらのフィールドも変更しません。
- `cs(Cookie)`はサイズが大きく、セッショントークンを含むため有効にしません。必要な場合は、ログのフィールドに`Cookie`を手動で追加してください。

推奨設定の不足は`[MISSING]`として表示し、終了コードには影響しません。イベントログを読み取れない場合は`[UNKNOWN]`と表示し、`audit-iis`は終了コード`1`を返します。

管理者として実行してください。`audit-iis`は読み取り専用で、各設定の状態とルールごとに不足している条件を表示します。IISのWebサービス(`W3SVC`)が未インストールの場合、`audit-iis`と`configure-iis`では`[N/A]`と表示し、システム全体の監査ポリシーを変更しません。サービスが停止していてもインストール済みなら確認対象です。IISがインストール済みで`appcmd.exe`を利用できない場合は、`[UNKNOWN]`と表示して設定変更前に終了します。

## configure-iis

以前のバージョンのIISバックアップも同じ端末で利用できます。`configure-sacl`のバックアップIDとは区別してください。

`configure-iis`では変更予定を一覧表示し、`-Auto`を指定しない限り実行前に確認します。`-Control`を省略すると4グループすべてが対象です。対象を絞るには`-Control AuditPolicy,Sacl`のようにグループ名を指定してください。グループ名が空の場合や未対応の引数がある場合は、ホストの確認前に終了します。`-WhatIf`は使用できません。設定の確認には`audit-iis`を使用してください。

- `AuditPolicy`: レガシーのカテゴリ監査ポリシーがサブカテゴリ監査ポリシーを上書きしないように`SCENoApplyLegacyAuditPolicy=1`を設定し、*ファイルシステム*と*レジストリ*の**成功**監査を有効にします。失敗監査は変更しません。各サブカテゴリの変更直前に優先設定を再確認し、サブカテゴリの設定が優先されることを確認できなければ、以降のポリシー変更を中止します。
- `Sacl`: **既存の**`AutoGenKeys`キー(とそのサブキー)と、WinSxSの`aspnet_webadmin`の`default.aspx`ファイルに、`Everyone`の成功監査エントリを1つ追加します。書き込むのはSACLだけなので、TrustedInstallerが所有するWinSxSのファイルでも、所有者、DACL、既存の監査エントリはそのまま残ります。存在しないキーやファイルは作成せず、IISがないホストには監査エントリを追加しません。`AutoGenKeys`はASP.NETがアプリケーションプールを初めて起動した後に作成されるため、最初のASP.NETアプリケーションが動いた後にもう一度実行してください。

  [`loadUserProfile`](https://learn.microsoft.com/ja-jp/iis/configuration/system.applicationhost/applicationpools/add/processmodel/)が有効な場合、ASP.NETは`HKU\<アカウントのSID>\Software\Microsoft\ASP.NET\<バージョン>`にマシンキーを保存することがあります。従来のASP.NETのキーを確認する際は、**マネージド コードなし**（`managedRuntimeVersion`が空文字列）のプールを除外します。この設定のプールがアイドル状態でプロファイルが読み込まれていなくても、監査を妨げません。同じアカウントを.NET Frameworkのプールでも使用している場合は確認対象になります。カスタムアカウントや組み込みサービスアカウントを含め、SIDごとに1回だけ確認します。`HKLM`に以前のキーが残っていても、プロファイルを確認します。バージョン別のサブキーに`AutoGenKeyV4`などの値名があれば、既存の親キー`Software\Microsoft\ASP.NET`とそのサブキーを監査対象にします。マシンキーの値そのものは読み取りません。

  WELAはハイブを読み込みません。既存のプロファイルが`[NOT LOADED]`と表示された場合は、対象プールのASP.NETページにアクセスし、プールが稼働している間にもう一度実行してください。設定済みの監査エントリはアンロード後も残ります。アカウントを特定できない場合やプロファイルを読み取れない場合は`[UNKNOWN]`と表示し、他の対象の確認を続けます。プロファイルがまだ作成されていない場合は、監査するキーもありません。
- `W3cLogging`: `appcmd.exe`を使い、サイトの既定値(セントラルW3Cモードの場合はセントラルW3Cログ)と、独自のログ設定を持つサイトに不足しているフィールドを追加し、W3C形式でファイルに書き出すようにします。また、サーバーと、それを上書きしているアプリケーションに`dontLog=false`と`selectiveLogging=LogAll`を設定します。既存のフィールドの順序は変わりません。
- `DfirLogging`: `appcmd.exe`を使い、サイトの既定値(セントラルW3Cモードの場合はセントラルW3Cログ)に[推奨フィールド](#調査に役立つ推奨ログ)を追加し、`logTargetW3C`に`ETW`を追加し、`X-Forwarded-For`のカスタムフィールド(`sourceType`は`RequestHeader`)をサイトの既定値に追加します。独自のカスタムフィールドを持つサイトはサイトの既定値のカスタムフィールドを使わないため、そのサイトの一覧に`X-Forwarded-For`を追加します。サイトの一覧が既定値と同じ場合は、既定値を更新してから再確認し、引き続きヘッダーが欠けているサイトにだけ追加します。独自のフィールドやログの出力先を設定しているサイトには、不足している値をそのサイトの設定に追加します。継承している設定は継承したままにし、既存のフィールドとカスタムフィールドは残します。続いて`Microsoft-IIS-Logging/Logs`と`Microsoft-IIS-Configuration/Operational`を有効にし、最大サイズを128 MBに引き上げます。それより大きいログのサイズは変更しません。`W3cLogging`だけではこれらの設定を追加せず、`DfirLogging`だけではルールに必要なフィールドを追加しません。

継承された有効な監査エントリも判定に含めます。条件付きのエントリだけでは全員を監査できると判断しません。レジストリの場合はキー自体とすべての階層のサブキーを監査できる必要があります。リクエストの記録については、サーバー側の設定後に各アプリケーションを再確認し、親の設定を継承している場合は個別の設定を追加しません。

### 設定を変更する前に

まず`audit-iis`で各アプリケーションに実際に適用されている設定を確認してください。管理者として起動したターミナルから`powershell.exe -NoProfile -File .\WELA.ps1 audit-iis`を実行すると、監査エントリの読み取りに必要な権限を有効にする範囲を、そのPowerShellプロセスに限定できます。

- グループポリシーの設定とセキュリティログの容量を確認してください。監査ポリシーの優先設定はコンピューター全体に影響します。成功監査を有効にすると、既に監査エントリが設定されている他のファイルやレジストリキーへのアクセスも記録される場合があります。
- すべてのリクエストをW3C形式で記録する前に、ディスクの空き容量、ログの保存期間、アクセス権、ログ解析ツールへの影響を確認してください。URLのクエリ文字列には機密情報が含まれる場合があります。
- `DfirLogging`はクライアントのアドレス(`X-Forwarded-For`)、参照元のページ、ホスト名をログに追加します。プライバシーに関する要件を確認してください。IISのイベントログごとに少なくとも128 MBのディスク容量を確保してください。カスタムフィールドを含むログは、`u_ex261217_x.log`のように`_x`が付いた新しいファイルに書き込まれます。
- IISの復元が必要になる場合に備えてメンテナンス時間を確保してください。WELAの実行中は、他のツールや管理者による設定変更を避けてください。

### バックアップと復元

`configure-iis`は実行の確認後、**最初の設定変更の前に**元の設定を保存して検証します。`-Auto`を指定した場合も同じです。検証に失敗した場合は設定を変更しません。`audit-iis`の実行時、確認時にキャンセルした場合、変更予定がない場合はバックアップを作成しません。バックアップは実行したサーバー内に保存されます。画面に表示されるバックアップIDと復元コマンドを控えてください。

| 対象 | 復元内容 |
| --- | --- |
| `AuditPolicy` | ファイルシステムとレジストリの成功監査、および監査ポリシーの優先設定を元に戻します。元のレジストリ値が存在しなかった場合は未設定に戻します。失敗監査や他のサブカテゴリは変更しません。 |
| `Sacl` | 変更したファイルとレジストリキーの監査エントリを元に戻します。所有者やアクセス許可は維持されます。 |
| `W3cLogging` | 同じIDのAppCmdバックアップを使います。**[復元時にIISが停止](https://learn.microsoft.com/ja-jp/iis/get-started/getting-started-with-iis/getting-started-with-appcmdexe)**し、ログ設定以外も含めてサーバー全体のIIS構成が元に戻ります。 |
| `DfirLogging` | IISイベントログごとに有効/無効の状態と最大サイズを一度の操作で元に戻します。`DfirLogging`がIIS構成を変更した場合は、AppCmdバックアップも復元します。 |

WELAは、実際にIIS構成を変更したグループを記録します。`DfirLogging`が変更したのが2つのWindowsイベントログだけなら、復元時にIISは停止せず、`W3cLogging`の設定も維持されます。両グループがIIS構成を変更した場合は、どちらを選んでも**同じサーバー全体のAppCmdバックアップ**を復元します。復元計画には両グループがまとめて表示されます。旧バージョンのバックアップではIIS構成の変更を`W3cLogging`として扱います。

元のサーバーで64ビットのPowerShellを管理者として起動します。まずIDの一覧を表示し、例のIDを、取り消したい実行時に表示されたIDに置き換えてください。

```powershell
.\WELA.ps1 configure-iis -Action ListBackups
$id = 'WELA-20261213-090000-0123456789ab'
.\WELA.ps1 configure-iis -Action Restore -Backup $id
```

復元する項目を確認してから`y`を入力してください。Enterだけを押すとキャンセルします。`-Auto`を指定すると確認を省略します。IISを停止せずに**Windowsの監査設定だけ**を戻す場合は、代わりに次のコマンドを使います。

```powershell
.\WELA.ps1 configure-iis -Action Restore -Backup $id -Control AuditPolicy,Sacl
```

イベントログは、有効/無効の状態と最大サイズを元の値どおりに戻します。ログに記録済みのイベントは削除しないため、ログファイルが復元後の最大サイズより大きいままになることがあります。

復元前に、選択した各項目の現在の値を、変更前と変更後の値に照らして確認します。元に戻っている項目はスキップします。どちらの値とも一致しない場合は、他の管理者やグループポリシーによる変更を確認してください。影響を受けていないグループだけを選んで復元することもできます。コンピューター側の設定だけを復元する場合、ユーザープロファイルは確認しません。プロファイル内の監査エントリを復元するには、同じSIDのハイブが読み込まれ、元のASP.NET親キーが存在する必要があります。子キーの値がなくなっていても復元できます。対象プロファイルが未読み込みの場合は何も変更せずに終了します。対象プールのページにアクセスしてから再実行してください。AppCmdがIISを再起動するとプロファイルがアンロードされることがあるため、プロファイル内の監査エントリを先に復元します。IISを復元したらサービスとサイトの動作を確認し、`audit-iis`で不足しているログ設定を再確認してください。

**復元できる範囲**は対象の設定に限られます。Webサイトのコンテンツ、イベントログの記録、グループポリシーオブジェクトは含みません。ローカルのAppCmdバックアップで保護できない共有構成や、対象のログ設定を外部ファイルに保存している環境では、IISの設定変更を拒否します。エラーが発生しても適用済みの変更は自動で元に戻りません。変更後の記録を保存する前に処理が中断した場合は、対話モードでWindowsの対象グループを選び、変更計画と一致する設定だけを復元してください。IISを手動で復元する場合は事前にIIS管理者が該当するAppCmdバックアップを確認してください。

`%ProgramData%\WELA-IisAuditing`内の`.before`と`.after`はセットで保管してください。WindowsのDPAPIをコンピューター単位で使用し、ディレクトリへのアクセスをAdministratorsとSYSTEMに制限しています。IISの設定を変更した場合は`%SystemRoot%\System32\inetsrv\backup`内の同じIDのバックアップも、動作確認が完了するまで保管してください。

### アプリケーションの再確認と結果

`configure-iis`では、再確認が必要なアプリケーションをまとめて表示します。変更対象がアプリケーション設定のみの場合でも、`-Auto`を指定しない限り実行前に確認します。親の設定を変更した後に各アプリケーションを再確認し、失敗した場合はアプリケーション名と理由を個別に表示します。以下は25件が再確認の対象になった場合の出力例です。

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
- `X-Forwarded-For`という名前のカスタムフィールドが、既に別の情報源を記録している。

サーバー、サイト、アプリケーションの設定を確認します。[URL単位のログ設定](https://learn.microsoft.com/ja-jp/iis/configuration/system.webserver/httplogging/)は別途確認してください。各設定の書き込み前後に値を確認し、最後に選択したグループを再検証します。

| アクション | 終了コード `0` | 終了コード `1` |
| --- | --- | --- |
| `audit-iis` | 確認が完了した。`[MISSING]`は見直すべき設定を示す。 | 設定がブロックされている、状態が不明、または読み取れない。 |
| `configure-iis` | 検証に成功した、変更が不要だった、またはユーザーが変更を見送った。 | 選択したグループにブロックされた設定や変更失敗がある、または変更後も要件を満たしていない。 |
| `configure-iis -Action ListBackups` | ローカルのバックアップIDを一覧表示した。 | 保存先を読み取れない、または安全性を確認できない。 |
| `configure-iis -Action Restore` | 対象の設定を復元した、既に元の状態だった、または復元を見送った。 | バックアップの検証、設定の確認、または復元に失敗した。 |

IIS未インストール時、`audit-iis`と`configure-iis`の終了コードは`0`です。引数が無効な場合の終了コードは`1`です。

**`[READY]`はログを記録する前提条件が整ったことを示します。** レジストリの読み取りを確認するには、Security 4663で`ObjectType`が`Key`であり、`AccessList`に`%%4432`（値の照会）または`%%4435`（サブキーの列挙）が含まれるかを確認します。レジストリキーは記録されますが、読み取った値の名前は記録されません。プロファイル内のキーでは、`ObjectName`が`\REGISTRY\USER\<SID>\Software\Microsoft\ASP.NET\4.0.30319.0`のようになります。`ObjectName`に`AutoGenKey`が含まれることを条件とするHayabusaルールは、このイベントに一致しません。検知を検証する際は、イベントのパスとプロセスも確認してください。WinSxSのファイルの監査エントリはWindowsが.NETコンポーネントを更新したときに置き換えられることがあるため、更新後に`audit-iis`をもう一度実行してください。

#### IISの実行例
不足している設定を確認する:
```
./WELA.ps1 audit-iis
```

確認プロンプトを表示してすべて設定する:
```
./WELA.ps1 configure-iis
```

IISのW3Cログだけを確認なしで設定する:
```
./WELA.ps1 configure-iis -Control W3cLogging -Auto
```

調査に役立つ推奨ログだけを、確認プロンプトを表示して設定する:
```
./WELA.ps1 configure-iis -Control DfirLogging
```

## update-rules
#### `update-rules` command examples
WELAのSigmaルール設定ファイルを更新する:
```
./WELA.ps1 update-rules
```

4つのファイルすべてをダウンロードしてから設定ファイルを置き換えます。ダウンロードに失敗すると、既存の設定ファイルを変更せずに終了コード`1`を返します。
単一ファイルの`WELA.ps1`では、`update-rules`はスクリプトと同じ場所の`config`フォルダーにファイルを保存します。WELAは組み込みの設定の代わりに、そのファイルを使います。
