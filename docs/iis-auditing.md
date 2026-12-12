# NemesIIS and IIS2Bleed detection prerequisites

`iis-auditing` checks or configures the logging that two sets of rules need on an IIS server:

- The Hayabusa Security-log rules for **NemesIIS (CVE-2026-142748)**. They match Security event 4663, which Windows writes only when File System or Registry success auditing is enabled **and** the object has an audit entry (SACL).
  - *IIS Worker Reading ASP.NET Web Administration Page From WinSxS* (`04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5`, SigmaHQ #6747) needs ReadData auditing on the `aspnet_webadmin` `default.aspx` files in `%SystemRoot%\WinSxS`.
  - *ASP.NET Auto-Generated Machine Key Registry Access* (`8a02565f-8de3-49f1-a0cf-9e10a797632e`, SigmaHQ #6750) needs Query Value and Enumerate Subkeys auditing on the ASP.NET `AutoGenKeys` keys.
- Kumade's `sigma-scan` rules for **NemesIIS** and **IIS2Bleed (CVE-2026-145705)**, which read IIS W3C text logs. They need the `date`, `time`, `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `sc-substatus` and `sc-win32-status` fields, and IIS must log every request: the IIS2Bleed correlation pairs a 404 short-name request with a later 206 reply from the same client.

```powershell
./WELA.ps1 iis-auditing -ResultsPath iis-audit.json
./WELA.ps1 iis-auditing -IisAuditAction Plan -ResultsPath iis-plan.json
./WELA.ps1 iis-auditing -IisAuditAction Configure -DryRun
./WELA.ps1 iis-auditing -IisAuditAction Configure -Auto -BackupPath C:\WelaBackups\iis-001 -ResultsPath iis-result.json
./WELA.ps1 iis-auditing -IisAuditAction Configure -IisAuditControl W3cLogging -Auto
```

Audit (the default) and Plan are read-only. Run them elevated: reading a SACL needs `SeSecurityPrivilege`, and an unreadable SACL makes the result `Unknown` (exit code 1). Each rule is reported as `PrerequisitesObserved`, `PrerequisitesMissing` (with the missing settings) or `NotApplicable`, for example when IIS is not installed. Hosts without IIS get no SACL, because both NemesIIS rules need an IIS worker or an ASP.NET application. Use native 64-bit Windows PowerShell 5.1 or PowerShell 7.

## What Configure changes

Configure requires an administrator. `-IisAuditControl` selects one or more of the three groups; all three run by default.

| Group | Change |
|---|---|
| `AuditPolicy` | `SCENoApplyLegacyAuditPolicy=1`, so that legacy category policy cannot override subcategories, then **success** for *File System* and *Registry*, in minimum mode: other enabled bits are kept. An unknown precedence type or value is preserved and blocks the subcategory writes. |
| `Sacl` | One explicit `Everyone` success audit ACE on each **existing** target. `HKLM\SOFTWARE\Microsoft\ASP.NET\<version>\AutoGenKeys` (and the `WOW6432Node` copy) gets `QueryValues, EnumerateSubKeys` for the key and its subkeys. Each `default.aspx` directly inside a `%SystemRoot%\WinSxS\*aspnet_webadmin*` directory gets `ReadData`. Missing keys and files are never created. |
| `W3cLogging` | Missing settings only, through `appcmd.exe`. Logging stays `W3C`, enabled and written to a file (`logTargetW3C` gains `File`; `ETW` is kept). The eight fields are added to `siteDefaults`, or to `centralW3CLogFile` in central W3C mode, and to any site that overrides them; existing fields stay in order. `httpLogging` is set to `dontLog=false` and `selectiveLogging=LogAll` at server level and for any application that overrides it. |

Two states are reported as `Blocked` and not changed, because fixing them changes more than logging fields:

- The IIS **HTTP Logging** role service (`HttpLoggingModule`) is not installed or not enabled. Without it, IIS writes no site logs whatever the `logFile` settings say. Install it with `Install-WindowsFeature Web-Http-Logging` or the DISM feature `IIS-HttpLogging`.
- Central **binary** logging writes no W3C text logs. Switching `centralLogFileMode` changes where every site logs, so do it deliberately.

The SACL write uses the same native writer as [`targeted-sacl`](selected-sacl-configuration.md). It opens the object by handle (refusing links, reparse points and redirected file paths), compares the identity and descriptor with the journaled read, and sets only the SACL, appending one ACE. The owner, group, DACL and existing audit entries are preserved. On the `AutoGenKeys` keys, Windows propagates the inheritable ACE to the existing per-identity subkeys; that propagation is not separately snapshotted.

Before each change, the original value or descriptor is appended to `before.jsonl` in a new backup directory, and `applicationHost.config` is copied there before the first IIS change. A changed descriptor, logging mode, site or application between the plan, the prompt and the write refuses that control. Every applied control is read back immediately and again at the end. `-DryRun` changes nothing and creates no backup directory. A second run is idempotent.

## Recovery

Keep the backup directory and results. To undo an audit policy or precedence change, restore the journaled value. To undo a SACL, remove only the `Everyone` ACE that the journal shows was added, or restore the SACL from the journaled descriptor; never replace the owner or DACL. To undo the IIS changes, compare the backed-up `applicationHost.config` with the current file and reverse only the logging attributes named in the journal, or restore the copy if nothing else changed since. Audit entries on WinSxS files can be replaced when Windows services the .NET component; run Audit again after updates.

## Scope and validation

The command does not generate events or log lines, does not change other subcategories, Handle Manipulation, Sysmon, forwarding or log sizes, and does not inspect `web.config` files: `httpLogging` is locked to `applicationHost.config` by default. Security 4663 records the key but not which value was read, and the rules match only `w3wp.exe`, `powershell.exe`, `pwsh.exe` and `reg.exe`. Reports carry `ReadyRuleCredit=0`: readback is not proof that a rule matched.

The disposable hosted Windows test installs IIS with ASP.NET 4.x on Server 2022 and 2025 under both engines, removes the prerequisites, and exercises the public Audit, Plan, DryRun, Configure and repeat commands. It reads a WinSxS `default.aspx` and queries `AutoGenKeys` (when ASP.NET created it) to collect the matching Security 4663 events, requests a short-name URL and checks the W3C header and log line, and then restores the original audit policy, precedence, SACL bytes and `applicationHost.config`. Failed cleanup fails CI.
