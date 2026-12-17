# Command List

## Read-only checks

| Command | What it checks |
| --- | --- |
| [`audit-filesize`](usage.md#audit-filesize) | Windows event log sizes |
| [`audit-iis`](usage.md#audit-iis) | IIS W3C request logging, audit policy, ASP.NET audit entries and recommended DFIR logging |
| [`audit-sacl`](usage.md#audit-sacl) | File and registry auditing, with optional per-target and per-rule CSV reports |
| [`audit-settings`](usage.md#audit-settings) | Windows logging settings against a baseline |

## Configuration and maintenance

| Command | What it changes |
| --- | --- |
| [`configure`](usage.md#configure) | Apply, back up or restore the Windows logging baseline |
| [`configure-iis`](usage.md#configure-iis) | IIS request logging, related Windows audit settings and recommended DFIR logging |
| [`configure-sacl`](usage.md#configure-sacl) | Object access audit policy and targeted file and registry audit entries |
| [`update-rules`](usage.md#update-rules) | Local WELA rule configuration files |

`configure`, `configure-iis` and `configure-sacl` each manage their own local backups. To take a manual baseline snapshot, use `.\WELA.ps1 configure -Action Backup`. Use `-Action ListBackups` to find an ID, then `-Action Restore -Backup <ID>` on the original computer. Use `-Help` after any command for its options.
