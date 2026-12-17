# コマンド一覧

## 読み取り専用の確認

| コマンド | 確認対象 |
| --- | --- |
| [`audit-filesize`](usage.ja.md#audit-filesize) | Windowsイベントログのサイズ |
| [`audit-iis`](usage.ja.md#audit-iis) | IISのW3Cログ、監査ポリシー、ASP.NETの監査エントリ、調査に役立つ推奨ログ |
| [`audit-sacl`](usage.ja.md#audit-sacl) | ファイルとレジストリの監査状況。対象別・ルール別のCSV出力にも対応 |
| [`audit-settings`](usage.ja.md#audit-settings) | Windowsのログ設定とベースラインの差異 |

## 設定変更とメンテナンス

| コマンド | 変更対象 |
| --- | --- |
| [`configure`](usage.ja.md#configure) | Windowsの推奨ログ設定の適用、バックアップ、復元 |
| [`configure-iis`](usage.ja.md#configure-iis) | IISのリクエストログ、関連するWindowsの監査設定、調査に役立つ推奨ログ |
| [`configure-sacl`](usage.ja.md#configure-sacl) | オブジェクトアクセスの監査ポリシーと、対象ファイル・レジストリキーの監査エントリ |
| [`update-rules`](usage.ja.md#update-rules) | WELAのローカルルール設定ファイル |

`configure`、`configure-iis`、`configure-sacl`はそれぞれ個別にバックアップを管理します。ベースライン設定を手動で保存するには、`.\WELA.ps1 configure -Action Backup`を実行します。設定を変更した端末で、各コマンドに`-Action ListBackups`を付けてIDを確認し、`-Action Restore -Backup <ID>`で復元します。各コマンドのオプションは`-Help`で確認できます。
