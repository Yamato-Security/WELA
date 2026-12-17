# 変更履歴

!!! info "情報"
    このページはプロジェクトの [`CHANGELOG.md`](https://github.com/Yamato-Security/WELA/blob/main/CHANGELOG-Japanese.md) を反映したものです。ダウンロードは [リリースページ](https://github.com/Yamato-Security/WELA/releases) をご覧ください。

## 3.2.0 [2026/xx/xx] - IIS Armageddon リリース

**改善:**

- `audit-iis`で、侵害されたWebサーバーの調査に役立つIISのログ設定も確認し、`configure-iis`で設定するようにした。対象は、W3Cフィールドの`sc-bytes`、`cs-bytes`、`cs-host`、`s-ip`、`s-port`、`cs(Referer)`、`cs-version`、`s-computername`、プロキシの背後にある実際のクライアントを記録する`X-Forwarded-For`カスタムフィールド、すべてのリクエストの記録を`Microsoft-IIS-Logging/Logs`イベントログにも残すETWへの出力、モジュールやハンドラーの追加などの構成変更を記録する`Microsoft-IIS-Configuration/Operational`ログである。両方のイベントログの最大サイズは128 MB以上にする。これらの推奨設定は、Kumadeの`sigma-scan`に必要なフィールドとは別の出力セクションと`-Control DfirLogging`グループで扱う。既存のフィールドとカスタムフィールドは残し、セントラルW3CログやIIS 8.0以前で保存できない設定は未対応として報告する。 (#524) (@YamatoSecurity)

## 3.1.0 [2026/12/14] - IIS Armageddon リリース

**改善:**

- `configure`に変更前の自動バックアップと、`-Action Backup`による手動バックアップ、`-Action ListBackups`による一覧表示、`-Action Restore -Backup <ID>`による復元機能を追加した。元の端末でイベントログ、レジストリ、監査ポリシー、AD CSの設定をまとめて復元するか、対象を選んで復元できる。 (#520) (@YamatoSecurity)
- リリースに、設定ファイルを組み込んだ単一ファイルの`WELA.ps1`を追加した。コピーするファイルは1つだけで済む。リリースzipは従来どおり設定ファイルを`config`フォルダーに置くため、PowerShellのスクリプトブロックログに記録されるのはスクリプトだけである。単一ファイルと同じ場所に`config`フォルダーがあれば、`update-rules`でダウンロードしたファイルを含め、そちらが優先される。 (#522) (@YamatoSecurity)

**バグ修正:**

- `configure`が送信NTLMトラフィック（`RestrictSendingNTLMTraffic`）を`2`（すべて拒否）に設定しており、リモートサーバーへのNTLM認証がブロックされていた。`1`（すべて監査）を設定するように修正した。すべて拒否は意図的なポリシーの場合もあるため、既存の`2`は対話モードで確認した場合にのみ変更する。`-Auto`ではそのまま残し、監査に切り替えるコマンドを表示する。 (#521) (@YamatoSecurity)
- 設定ファイルを読み込めない場合に`audit-settings`が、ダウンロードや保存に失敗した場合に`update-rules`が成功扱いになる問題を修正した。パスに角かっこが含まれる場合もファイルを正しく更新できるようにした。 (#522) (@YamatoSecurity)

## 3.0.0 [2026/12/13] - IIS Armageddon リリース

**改善:**

- 読み取り専用の`audit-iis`、`audit-sacl`と設定変更用の`configure-iis`、`configure-sacl`を分離した。両方の設定コマンドで、変更前の自動バックアップ、`-Action ListBackups`での一覧表示、`-Action Restore -Backup <ID>`での復元に対応した。 (#519) (@YamatoSecurity)
- `audit-sacl`を追加し、実際の監査エントリと成功監査の状態を対象別・ルール別に確認できるようにした。`audit-settings`の利用可能なルール数にも反映した。既存のキーのみを監査する対象をさらに57個追加し、ScreenConnectの監査権限も修正した。イベント量が多い31個の対象は`configure-sacl -IncludeNoisy`で追加できる。ユーザー別の`User Shell Folders`も任意に変更した。 (#516) (@YamatoSecurity)
- IISサーバーでNemesIIS (CVE-2026-142748)とIIS2Bleed (CVE-2026-145705)の検知に必要なログ設定を確認する`audit-iis`と、設定を変更する`configure-iis`を追加した。HayabusaのSecurity 4663ルール向けにファイルシステムとレジストリの成功監査、およびASP.NETの`AutoGenKeys`キーとWinSxSの`aspnet_webadmin`の`default.aspx`ファイルへの対象を絞った監査SACLを設定し、Kumadeの`sigma-scan`ルールが読むIIS W3Cログのフィールドとリクエストの記録を設定する。不足している設定だけを追加し、HTTPログの役割サービスがない場合とセントラルバイナリログの場合は変更せずに報告する。設定変更前にローカルバックアップを作成して検証する。`-Action ListBackups`でIDを確認し、`-Action Restore -Backup <ID>`で対象の設定を復元できる。 (#513) (@YamatoSecurity)
- `configure-sacl`の対象を、現在のSigmaとHayabusaのルールが読むレジストリキーに合わせて更新した。認証情報の窃取(WDigest、LSA、SAM、SysKey)、防御回避(ポリシー、イベントログのチャネル、ETWのAutoLogger、コードの整合性)、永続化(シェル拡張、印刷モニター、Officeアドイン、COMサーバー)に関するキーを215個追加し、ScreenConnectの拡張機能フォルダーも追加した。キーが存在するだけでWindowsの動作が変わるものがあるため、新しいキーのほとんどは既存の場合だけ監査する(新しい`registry_existing`と`user_registry_existing`セクション)。たとえば空の`Control\MiniNt`キーがあるとイベントログの記録が止まる。また、SACLの書き込みにはキーのアクセス許可を変更する権限が不要なため、`KnownDLLs`やシステムのCOMサーバーなど、TrustedInstallerが所有するキーにも監査エントリを設定するようにした。 (#516) (@YamatoSecurity)
- サービスの監査範囲をサービスキーと特定のサブキーに絞り、アイドル時のイベント量を削減した。`configure-sacl`は既存の監査エントリを維持する。旧設定を移行する場合は、既存のポリシーを確認してから`-MigrateServiceAuditing`を指定する。`Classes\*`の扱い、サービス監査のエラー表示、旧バージョンとの互換性を修正し、`AutodialDLL`とWinSockカタログの監査設定を個別に確認するようにした。 (#517) (@YamatoSecurity)
- ベースライン定義を`WELA.ps1`から`config/baselines.json`に外部化し、ベースラインの追加・変更をJSONの編集のみで行えるようにした。 (#358) (@fukusuket)
- `Microsoft-Windows-DFSN-Server/Admin`チャネルを`audit-settings`と`audit-filesize`の確認対象に追加した。 (#358) (@fukusuket)
- MITRE ATT&CK Navigatorのヒートマップを ATT&CK v19 に対応させ、ATT&CK側でrevokedとなった技術IDを置換先に書き換えるようにした(例: v19で`T1685`に統合された`T1562`と`T1562.001`)。Navigatorはrevokedのエントリを黙って破棄するため、従来はその分のカバレッジがヒートマップから欠落していた。 (@fukusuket)
- `audit-iis`で、`loadUserProfile=true`のIISアプリケーションプールが使用するプロファイル内のASP.NETマシンキーも監査対象にした。カスタムアカウントにも対応し、未読み込みと読み取りエラーを区別して表示する。プロファイル内の監査エントリはIISの再起動前に復元する。 (#518) (@YamatoSecurity)

**バグ修正:**

- `configure`で全てのホストに`AuditNTLMInDomain=2`を設定していた問題を修正し、ドメインコントローラと確認できたホストにのみ`7` (Enable all)を設定するようにした。その他のホストや役割を判定できないホストでは、この設定を変更しない。ドメインNTLM監査設定を明示的に表示し、設定後の値の確認とレジストリエラーの報告にも対応した。 (#389) (@Shirofune-Security)
- ルールのフィルタ条件が全て適用されず最後の条件のみが適用されていたため、ルール数が正確ではなかった。 (#358) (@fukusuket)
- 依存するログが無効になっているルールも使用可能として報告されていた。 (#358) (@fukusuket)
- 複数のカテゴリに属するルールが重複してカウントされ、CSVファイルにも重複して出力されていた。 (#358) (@fukusuket)
- どのカテゴリにも一致しないルールがCSVファイルとカバレッジの母数から除外されていた。現在は`Uncategorized`として報告される。 (#358) (@fukusuket)
- 使用率のしきい値が文字列として比較されていたため、割合の表示色が正しくなかった。 (#358) (@fukusuket)
- 監査が有効であるにもかかわらず`Success and Failure`が赤色で表示されていた。 (#358) (@fukusuket)
- MITRE ATT&CK Navigatorのレイヤーに不正なテクニックIDが含まれ、またUTF-16で出力されるためATT&CK Navigatorで読み込めなかった。 (#358) (@fukusuket)
- WELAが配置されているディレクトリ以外から実行すると失敗していた。 (#358) (@fukusuket)
- `audit-filesize`で1つのログが存在しないだけでチェック全体が中断されていた。 (#358) (@fukusuket)
- PowerShellのログ設定を32bitのレジストリビューからしか読んでいなかったため、GPOで設定された端末が`Disabled`と報告されていた。 (#358) (@fukusuket)
- `auditpol`の出力のパースが失敗する場合があり、また管理者権限なしで`audit-settings`を実行すると誤った結果を報告していた。 (#358) (@fukusuket)
- `configure -Baseline ASD`が警告なくYamatoSecurityの設定を適用していた。 (#358) (@fukusuket)
- `update-rules`のダウンロードに失敗した場合、既存の設定ファイルが壊れる可能性があった。 (#358) (@fukusuket)
- `std`、`table`、`gui`の各出力形式でCSVの出力が一貫していなかった。 (#358) (@fukusuket)
- リリースとCSV作成のGitHub Actionsワークフローが失敗していた。 (#358) (@fukusuket)

**注意:** 上記の修正により、報告される使用率は2.1.0より低くなる(同一端末で23.38% -> 12.94%)。新しい値が正しい値であり、ログが無効なルールが使用可能としてカウントされなくなったことと、これまで除外されていたルールが母数に含まれるようになったことによるもの。

## 2.1.0 [2026/02/13] - Winter Release

**バグ修正:**

- 設定によりドメインコントローラのNetlogonが破損する可能性があった。 (#243) (@fukusuket) (この件を報告してくれた@feiglein74に感謝!)

## 2.0.0 [2025/11/16] - CODE BLUE リリース

**新機能:**

- MITRE ATT&CK Navigatorヒートマップに対応した。 (#11) (@fukusuket)
- Windows設定を様々なベースラインに構成するための`configure`コマンドを追加した。 (#12) (@fukusuket)
- Defender for Identityの必要なログに対応した。 (#114) (@fukusuket)

**バグ修正:**

- ルールカウントの一部が正確ではなかった。 (#99) (@fukusuket)
- タスクスケジューラのログ設定が正確に報告されていなかった。 (#100 (@fukusuket))

## 1.0.0 [2025/05/20] - AUSCERT/SINCON リリース

**新機能:**

- `audit-settings`: Windows Event Log audit policy settingsをチェックする
- `audit-filesize`: Windows Event Logファイルサイズをチェックする
- `update-rules`: WELAのSigmaルール設定ファイルを更新する
