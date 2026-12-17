# Changelog

!!! info
    This page mirrors the project [`CHANGELOG.md`](https://github.com/Yamato-Security/WELA/blob/main/CHANGELOG.md). See the [Releases page](https://github.com/Yamato-Security/WELA/releases) for downloads.

## 3.2.0 [2026/xx/xx] - IIS Armageddon Release

**Improvements:**

- `audit-iis` now also reports, and `configure-iis` enables, the IIS logging that helps when you investigate a compromised web server: the W3C fields `sc-bytes`, `cs-bytes`, `cs-host`, `s-ip`, `s-port`, `cs(Referer)`, `cs-version` and `s-computername`, an `X-Forwarded-For` custom field that records the real client behind a proxy, a copy of every request in the `Microsoft-IIS-Logging/Logs` event log (ETW), and the `Microsoft-IIS-Configuration/Operational` log, which records configuration changes such as an added module or handler. Both event logs are set to at least 128 MB. These recommendations have their own output section and `-Control DfirLogging` group, separate from the fields that Kumade's `sigma-scan` needs. WELA keeps existing fields and custom fields, and reports settings that central W3C logging or IIS 8.0 and earlier cannot store as unsupported. (#524) (@YamatoSecurity)

## 3.1.0 [2026/12/14] - IIS Armageddon Release

**Improvements:**

- Added automatic backups to `configure` and support for `-Action Backup`, `-Action ListBackups` and `-Action Restore -Backup <ID>`. Restore all or selected event log, registry, audit policy and AD CS settings on the original computer. (#520) (@YamatoSecurity)
- Releases now also include a single-file `WELA.ps1` with the config files built in, so there is only one file to copy. The release zip still keeps them in a `config` folder, so PowerShell script block logging records only the script. A `config` folder next to the single file takes precedence, including files that `update-rules` downloads. (#522) (@YamatoSecurity)

**Bug Fixes:**

- `configure` set outgoing NTLM traffic (`RestrictSendingNTLMTraffic`) to `2` (Deny all), which blocks NTLM authentication to remote servers. It now sets `1` (Audit all). Because Deny all can be an intentional policy, an existing `2` is replaced only when an operator confirms it interactively. `-Auto` keeps it and prints the command to switch to auditing. (#521) (@YamatoSecurity)
- Fixed incorrect success reports when `audit-settings` could not read the rules or `update-rules` failed to download or save a file. Updates now work in folders with square brackets in their names. (#522) (@YamatoSecurity)

## 3.0.0 [2026/12/13] - IIS Armageddon Release

**Improvements:**

- Separated read-only `audit-iis` and `audit-sacl` from `configure-iis` and `configure-sacl`. Both configuration commands back up changes automatically and support `-Action ListBackups` and `-Action Restore -Backup <ID>`. (#519) (@YamatoSecurity)
- Added read-only `audit-sacl` with per-target and per-rule CSV reports. `audit-settings` now checks actual object auditing before counting coverage. Added another 57 existing-only registry targets and corrected the ScreenConnect access mask. Use `configure-sacl -IncludeNoisy` for 31 optional high-volume targets, including per-user `User Shell Folders`, which is now opt-in. (#516) (@YamatoSecurity)
- Added `audit-iis` to check and `configure-iis` to set up the logging that the NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) detections need on an IIS server: File System and Registry success auditing plus targeted audit SACLs on the ASP.NET `AutoGenKeys` keys and WinSxS `aspnet_webadmin` `default.aspx` files for the Hayabusa Security 4663 rules, and the IIS W3C log fields and request logging that Kumade's `sigma-scan` rules read. WELA reports a missing HTTP Logging role service or central binary logging and leaves those choices to the administrator. Before changing settings, WELA verifies a local backup. Use `-Action ListBackups` to find the backup ID and `-Action Restore -Backup <ID>` to restore the selected settings. (#513) (@YamatoSecurity)
- `audit-iis` now checks ASP.NET machine keys in profiles used by IIS application pools with `loadUserProfile=true`, including custom accounts. It reports unloaded or unreadable profiles separately and `configure-iis` restores profile audit entries before IIS restarts. (#518) (@YamatoSecurity)
- Added a `configure-sacl` command that sets targeted audit SACLs on the autostart/persistence registry keys and sensitive files the detection rules watch, so File System (4663), Registry (4657) and Handle Manipulation (4656) auditing produce useful events without enabling global object auditing. It covers machine-wide objects plus per-user HKCU keys and profile AppData across all user profiles and the Default profile (so future users inherit the SACL). Targets live in `config/audit_sacl_targets.json`. (#361) (@YamatoSecurity)
- `configure-sacl` now covers the registry keys that the current Sigma and Hayabusa rules read: 215 more keys for credential access (WDigest, LSA, SAM, SysKey), defense evasion (policies, event log channels, ETW autologgers, Code Integrity) and persistence (shell extensions, print monitors, Office add-ins, COM servers), plus ScreenConnect extension folders. Most new keys are only audited where they already exist (the new `registry_existing` and `user_registry_existing` sections), because some keys change Windows just by existing. For example, an empty `Control\MiniNt` key stops event logging. Keys owned by TrustedInstaller, such as `KnownDLLs` and system COM servers, now get their audit entry too, because writing a SACL doesn't need permission to change the key's access rules. (#516) (@YamatoSecurity)
- Reduced idle registry events by limiting new service auditing to service keys and selected subkeys. `configure-sacl` preserves broad audit entries by default. Use `-MigrateServiceAuditing` after reviewing existing policies. Fixed literal `Classes\*` targeting, service error reporting, older client compatibility and separate checks for `AutodialDLL` and WinSock catalogs. (#517) (@YamatoSecurity)
- `configure` now also enables Detailed Tracking > Process Termination (4689), Object Access > Detailed File Share (5145), and (on domain controllers) LDAP query logging (Directory Service 1644 via NTDS `15 Field Engineering`), so a full detection baseline is applied without any manual `auditpol`/registry steps. (#361) (@YamatoSecurity)
- Baseline definitions were moved out of `WELA.ps1` into a `config/baselines.json` config file, so adding or changing a baseline is now a JSON-only edit. (#358) (@fukusuket)
- The `Microsoft-Windows-DFSN-Server/Admin` channel is now checked by `audit-settings` and `audit-filesize`. (#358) (@fukusuket)
- MITRE ATT&CK Navigator heatmaps are now generated for ATT&CK v19, and technique IDs that ATT&CK has revoked are rewritten to their replacements (for example `T1562` and `T1562.001`, which v19 folded into `T1685`). Navigator silently discards revoked entries, so that coverage used to disappear from the heatmap. (@fukusuket)

**Bug Fixes:**

- Fixed domain NTLM auditing: `configure` now sets `AuditNTLMInDomain=7` (Enable all) only on confirmed domain controllers, instead of writing `2` on every host. This setting is left unchanged on other hosts and hosts whose role cannot be determined. Audit output reports the domain NTLM setting, and configuration verifies registry writes and reports failures. (#389) (@Shirofune-Security)
- Rule filtering applied only the last criterion instead of all of them, so rule counts were inaccurate. (#358) (@fukusuket)
- Rules were reported as usable even when the logs they depend on were disabled. (#358) (@fukusuket)
- Rules that belong to multiple categories were counted and written to the CSV files multiple times. (#358) (@fukusuket)
- Rules that did not match any category were dropped from the CSV files and from the coverage total. They are now reported under `Uncategorized`. (#358) (@fukusuket)
- The utilization threshold was compared as a string, so the percentage was shown in the wrong color. (#358) (@fukusuket)
- `Success and Failure` was shown in red even though auditing was enabled. (#358) (@fukusuket)
- The MITRE ATT&CK Navigator layer contained invalid technique IDs and was written as UTF-16, which ATT&CK Navigator cannot read. (#358) (@fukusuket)
- Running WELA from a directory other than the one it is installed in failed. (#358) (@fukusuket)
- `audit-filesize` aborted the whole check when a single log was missing. (#358) (@fukusuket)
- PowerShell logging settings were only read from the 32-bit registry view, so a machine configured by GPO was reported as `Disabled`. (#358) (@fukusuket)
- Parsing of the `auditpol` output could fail, and running `audit-settings` without Administrator privileges produced a confidently wrong report. (#358) (@fukusuket)
- `configure -Baseline ASD` silently applied the YamatoSecurity settings. (#358) (@fukusuket)
- A failed download in `update-rules` could corrupt the existing config files. (#358) (@fukusuket)
- CSV output was inconsistent between the `std`, `table` and `gui` output types. (#358) (@fukusuket)
- The release and CSV creation GitHub Actions workflows were failing. (#358) (@fukusuket)

**Note:** because of the fixes above, the reported utilization is now lower than in 2.1.0 (23.38% -> 12.94% on the same machine). The new number is the correct one: rules whose logs are disabled are no longer counted as usable, and rules that were previously dropped are now included in the total.

## 2.1.0 [2026/02/13] - Winter Release

**Bug Fixes:**

- Configuration might break Netlogon on Domain Controllers. (#243) (@fukusuket) (Thanks to @feiglein74 for reporting this!)

## 2.0.0 [2025/11/16] - CODE BLUE Release

**New Features:**

- Support for MITRE ATT&CK Navigator heatmaps. (#11) (@fukusuket)
- Added a `configure` command to configure Windows settings to various baselines. (#12) (@fukusuket)
- Support for Defender for Identity required logs. (#114) (@fukusuket)

**Bug Fixes:**

- Some of the rule count was not accurate. (#99) (@fukusuket)
- TaskScheduler log settings were not accurately reported. (#100) (@fukusuket))

## 1.0.0 [2025/05/20] - AUSCERT/SINCON Release

**New Features:**

- `audit-settings`: Check Windows Event Log audit policy settings.
- `audit-filesize`: Check Windows Event Log file size.
- `update-rules`: Update WELA's Sigma rules config files.
