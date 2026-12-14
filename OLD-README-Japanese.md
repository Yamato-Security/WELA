<div align="center">
 <p>
    <img alt="WELA Logo" src="screenshots/WELA-Logo.png" width="20%">
  <h1>
   WELA (Windows Event Log Auditor) ゑ羅
  </h1>
<div align="center">
 [ <a href="OLD-README.md">English</a> ] | [<b>日本語</b>]
</div>
 </p>
</div>

---

<p align="center">
    <a href="https://conference.auscert.org.au/speaker/fukusuke-takahashi/"><img src="https://img.shields.io/badge/AUSCERT-2025-blue"></a>
    <a href="https://www.infosec-city.com/sin-25"><img src="https://img.shields.io/badge/SINCON-2025-blue"></a>
    <a href="https://codeblue.jp/program/time-table/day2-t3-02/"><img src="https://img.shields.io/badge/CODE%20BLUE-2025-blue"></a>
    <a href="https://github.com/Yamato-Security/wela/commits/main/"><img src="https://img.shields.io/github/commit-activity/t/Yamato-Security/wela/main" /></a>
    <a href="https://twitter.com/SecurityYamato"><img src="https://img.shields.io/twitter/follow/SecurityYamato?style=social"/></a>
</p>


# WELAについて
**WELA（Windows Event Log Analyzer、ゑ羅）** は、Windowsイベントログの設定とログサイズを監査するツールです。
Windowsイベントログは、DFIR（デジタルフォレンジックおよびインシデント対応）に不可欠な情報源であり、システムの動作やセキュリティイベントを可視化します。
**しかし、デフォルト設定では、不十分なログサイズ、監査設定によって、脅威の検知漏れを引き起こす**可能性があります。
WELAはこうした課題を洗い出し、Windowsイベントログ設定改善のための実用的な提案を行います。
また、**実際のSigmaルールの検知範囲に基づいてWindowsイベントログ設定を評価**し、現状の設定で何が検知できるかを把握できます。


# 関連プロジェクト

* [EnableWindowsLogSettings](https://github.com/Yamato-Security/EnableWindowsLogSettings) Yamato SecurityのWindowsイベントログ設定ガイド
* [EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide) Sigmaルールと主要なガイドにおける検知ギャップを可視化するツール
* [WELA-RulesGenerator](https://github.com/Yamato-Security/WELA-RulesGenerator) WELAのSigmaルール関連設定ファイルを生成するためのツール

# 目次

- [WELAについて](#welaについて)
- [関連プロジェクト](#関連プロジェクト)
- [目次](#目次)
- [スクリーンショット](#スクリーンショット)
  - [スタートアップ](#スタートアップ)
  - [audit-settings (stdout)](#audit-settings-stdout)
  - [audit-settings (gui)](#audit-settings-gui)
  - [audit-settings (table)](#audit-settings-table)
  - [audit-settings (mitre-attack-navigator)](#audit-settings-mitre-attack-navigator)
  - [audit-filesize](#audit-filesize)
  - [configure](#configure)
- [機能](#機能)
- [前提要件](#前提要件)
- [ダウンロード](#ダウンロード)
- [WELAの実行](#welaの実行)
- [コマンド一覧](#コマンド一覧)
- [コマンド使用例](#コマンド使用例)
  - [audit-settings](#audit-settings)
      - [`audit-settings` command examples](#audit-settings-command-examples)
  - [audit-filesize](#audit-filesize-1)
      - [`audit-filesize` command examples](#audit-filesize-command-examples)
  - [configure](#configure-1)
      - [`configure` command examples](#configure-command-examples)
  - [update-rules](#update-rules)
      - [`update-rules` command examples](#update-rules-command-examples)
- [Windowsイベントログの監査設定に関するその他の参考資料](#audit-resources)
- [貢献](#貢献)
- [不具合の報告](#不具合の報告)
- [ライセンス](#ライセンス)
- [貢献者](#貢献者)
- [謝辞](#謝辞)
- [X](#x)

# スクリーンショット

## スタートアップ
![WELA Startup](screenshots/startup.png)

## audit-settings (stdout)
![WELA Stdout](screenshots/stdout.png)
## audit-settings (gui)
![WELA GUI](screenshots/gui.png)

## audit-settings (table)
![WELA Table](screenshots/table.png)

## audit-settings (mitre-attack-navigator)
![WELA Mitre Attack Navigator](screenshots/mitre.png)

## audit-filesize
![WELA FileSize](screenshots/filesize.png)

## configure
![WELA Configure](screenshots/configure.png)

# 機能
- Windows Event Log Audit policyに対する評価
- 主要なWindowsイベントログ監査設定ガイドに基づくチェック
- Windows Event Logの監査設定を、実際のSigmaルールの検知範囲に基づいて評価
- Windows Event Logのファイルサイズを監査し、推奨サイズを提案
- 推奨されるWindowsイベントログ監査ポリシーとファイルサイズの設定

# 前提要件
* PowerShell 5.1+
* PowerShellをAdministrator権限で実行する

# ダウンロード

[リリースページ](https://github.com/Yamato-Security/wela/releases)から最新の安定版WELAをダウンロードしてください。

# WELAの実行
1.  [release zip file](https://github.com/Yamato-Security/wela/releases)を展開するか、単一ファイルの`WELA.ps1`をコピーする。zipでは設定ファイルが`config`フォルダーにあるため、PowerShellのスクリプトブロックログに記録されるのはスクリプトだけです。単一ファイルは設定を組み込んでいるため、実行するたびに1.7 MBのファイル全体が記録されます。
2. **Administrator権限**でPowerShellを開く。
3. `./WELA.ps1 help`を実行する

# コマンド一覧
- `audit-settings`: Windowsイベントログ監査ポリシー設定を評価する
- `audit-filesize`: Windowsイベントログファイルサイズを評価する
- `configure`: 推奨のWindowsイベントログ監査ポリシーとファイズサイズを設定する
- `update-rules`: WELAのSigmaルール設定ファイルを更新する

# コマンド使用例
## audit-settings
`audit-settings`コマンドは、Windowsイベントログ監査ポリシー設定を評価し、[Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings)、[Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)、[Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)の推奨設定と比較します。
RuleCountは、そのカテゴリ内のイベントを検出できる[Sigmaルール](https://github.com/SigmaHQ/sigma)の数を示します。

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

## update-rules
#### `update-rules` command examples
WELAのSigmaルール設定ファイルを更新する:
```
./WELA.ps1 update-rules
```

4つのファイルすべてをダウンロードしてから設定ファイルを置き換えます。ダウンロードに失敗すると、既存の設定ファイルを変更せずに終了コード`1`を返します。

<a id="audit-resources"></a>

# Windowsイベントログの監査設定に関するその他の参考資料

* [A Data-Driven Approach to Windows Advanced Audit Policy – What to Enable and Why](https://www.splunk.com/en_us/blog/security/windows-audit-policy-guide.html)
* [Audit Policy Recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)
* [Configure audit policies for Windows event logs](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection)
* [EnableWindowsLogSettings](https://github.com/Yamato-Security/EnableWindowsLogSettings)
* [Windows event logging and forwarding](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)
* [mdecrevoisier/Windows-auditing-baseline](https://github.com/mdecrevoisier/Windows-auditing-baseline)
* [palantir/windows-event-forwarding](https://github.com/palantir/windows-event-forwarding/tree/master/group-policy-objects)

# 貢献

わたしたちは、どんな形でも貢献を歓迎します。
プルリクエスト、ルール作成、サンプルログの提供が最も歓迎されますが、バグの報告や機能リクエストなども大歓迎です。

少なくとも、**私たちのツールやリソースが気に入ったら、GitHubでスターをつけて応援してください！**

# 不具合の報告

* 不具合の報告は、[こちら](https://github.com/Yamato-Security/wela/issues/new?assignees=&labels=bug&template=bug_report.md&title=%5Bbug%5D)からお願いします。
* このプロジェクトは現在も積極的にメンテナンスされており、バグの報告や機能のリクエストは大歓迎です。

# ライセンス

* WELAは、[MITライセンス](https://opensource.org/licenses/MIT)のもとでリリースされています。

# 貢献者

* Fukusuke Takahashi (コア開発者)
* Zach Mathis (プロジェクトリーダー, ツールデザイン, テスト,　など...) (@yamatosecurity)

# 謝辞

* [Australian Cyber Security Centre: Windows event logging and forwarding](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)
* [Microsoft: Advanced security auditing FAQ](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/advanced-security-auditing-faq)
* [SigmaHQ](https://github.com/SigmaHQ/sigma)

# X

WELAの最新情報、ルールの更新、Yamato Securityの他のツールなどについては、X[@SecurityYamato](https://twitter.com/SecurityYamato)で発信しています。