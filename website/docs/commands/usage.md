# Command Usage
## audit-settings
The `audit-settings` command checks the Windows event log audit policy settings and compares them with the recommended settings from [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), and [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` counts rules associated with the category. `UsableRuleCount` counts those currently
usable in that subcategory. For example, a Registry rule using event 4663 only counts under Registry,
even though File System can also generate 4663. Category totals count each rule ID once.
For Security object-access rules, check `SourceStatus`, `SaclStatus` and `SaclReason` in
`UsableRules.csv` and `UnusableRules.csv`. A limited mapping counts only when at least one
installed target is verified and none are unverified. An independent event path can also supply
coverage. For rules about other object types marked `PolicyOnly`, WELA keeps the original audit
subcategory result. Deprecated and unsupported object-access rules are excluded.
`-Debug` uses cached policy data and marks live SACL coverage unknown. The ideal Navigator
layer remains a policy projection.

Check the exit code before using the CSV reports. If `audit-settings` cannot load `security_rules.json`, it exits with code `1`. Reports from an earlier run may still be present.

### `audit-settings` command examples
Check with the default Yamato Security's recommended settings and save results to CSV:  
```
./WELA.ps1 audit-settings -Baseline YamatoSecurity
```

Check with the Australian Signals Directorate's recommended settings and save results to CSV:  
```
./WELA.ps1 audit-settings -Baseline ASD
```

Check with Microsoft's recommended Server OS settings and display results in a GUI:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Server -OutType gui
```

Check with Microsoft's recommended Client OS settings and display results in table format:  
```
./WELA.ps1 audit-settings -Baseline Microsoft_Client -OutType table
```

## audit-filesize
The `audit-filesize` command checks the Windows event logs' file size and compares them with the recommended settings from Yamato Security's recommendations.

### `audit-filesize` command examples
Check the Windows event log file size with Yamato Security's recommendations and save results to CSV:  
```
./WELA.ps1 audit-filesize -Baseline YamatoSecurity
```

## configure
The `configure` command sets the recommended Windows event log audit policy and file size.

Domain NTLM auditing (`AuditNTLMInDomain`) is set to `7` (**Enable all**) only on
confirmed domain controllers. Windows clients, member/standalone servers and
non-DC AD CS servers report **Not applicable** and retain any existing value.
An unavailable or unknown computer role is reported as **Unknown** and skipped.
Role detection uses `Win32_OperatingSystem.ProductType=2`, not the presence of
AD DS tools or a registry key. Before a change, WELA reports the previous numeric
value; legacy value `2` is not described as full auditing. Changes respect the
usual confirmation prompt or `-Auto` and are verified by a registry read-back.
`audit-settings` includes role applicability and the current value in its console
and CSV output. Incoming and outgoing NTLM controls are separate from this policy.

The [Microsoft NTLM auditing guidance](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection#configure-ntlm-auditing)
describes the policy and event collection prerequisites. A registry read-back
does not prove that events were generated, and GPO or MDM may overwrite a local
change. Validate benign domain NTLM activity and expected Operational events on
an isolated DC before deployment. `tests/DomainNtlm.Tests.ps1` uses mocked OS and
registry access; the associated Windows workflow runs Windows PowerShell 5.1 and
PowerShell 7 without changing host policy.

Live-DC validation for [issue #363](https://github.com/Yamato-Security/WELA/issues/363)
remains pending. Before closing that issue, record the Windows build and confirmed
DC role, the previous registry value/type, the verified `AuditNTLMInDomain=7`
DWORD, and representative NTLM event XML from benign test authentication. Also
check that a second run is idempotent and that clients, member servers and non-DC CAs leave
this domain-only setting unchanged. Mocked policy tests and console/CSV regression
tests do not provide this event-generation evidence.

Outgoing NTLM traffic (`RestrictSendingNTLMTraffic`) is set to `1` (**Audit all**). Windows then
logs NTLM authentication to remote servers in `Microsoft-Windows-NTLM/Operational` without
blocking it. WELA 3.0.0 and earlier set this value to `2` (**Deny all**) by mistake, which blocks
NTLM authentication to remote servers. Because Deny all can also be an intentional policy,
`configure` doesn't replace an existing `2` on its own: `-Auto` keeps it and prints the command to
change it, and an interactive run asks first, defaulting to No. To return a host that an earlier
WELA version configured to auditing, run:

```powershell
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -Name RestrictSendingNTLMTraffic -Value 1 -Type DWord
```

Incoming NTLM auditing (`AuditReceivingNTLMTraffic`) is set to `2` (**Enable auditing for all accounts**).

WELA checks the outgoing NTLM setting again before writing. If it has changed, review
Group Policy and run the command again. An outgoing NTLM read, write or verification
failure returns exit code `1`. The `configure` command rejects `-WhatIf` before any changes.

### Back up the current settings

Open an elevated 64-bit PowerShell session. The first two commands save a manual snapshot and list local backup IDs. They leave the Windows settings unchanged.

```powershell
.\WELA.ps1 configure -Action Backup
.\WELA.ps1 configure -Action ListBackups
```

Only `YamatoSecurity` is supported by `configure`. To review and apply the recommendations, run the following command separately.

```powershell
.\WELA.ps1 configure -Baseline YamatoSecurity
```

WELA asks about each proposed change. After you choose, it saves and verifies one backup **before the first write**. This also happens with `-Auto`, which skips confirmation. WELA checks the resulting state and reports an error if a setting fails to apply. An unchanged or cancelled run creates no automatic backup.

**Check the impact first.** Changing the local CA audit filter restarts Certificate Services if it is running. Check this before using `-Auto`.

### Restore the baseline settings

Use the exact `WELA-CONFIG-…` ID printed by `configure` on the original computer. Review the planned changes. Pressing Enter cancels the restore. WELA creates another verified backup before applying a restore so you can undo it.

```powershell
$id = Read-Host 'Enter the WELA-CONFIG backup ID'
.\WELA.ps1 configure -Action Restore -Backup $id
```

For a partial restore, select groups with `-Control`. The same groups are available for configuration and manual backups.

```powershell
.\WELA.ps1 configure -Action Restore -Backup $id -Control EventLogs,AuditPolicy
```

| Group | Settings |
| --- | --- |
| `EventLogs` | Maximum channel sizes and the enabled state of channels that WELA can enable |
| `Registry` | PowerShell logging, command-line auditing, NTLM policies and applicable LDAP diagnostics |
| `AuditPolicy` | Both success and failure bits for the 34 baseline audit subcategories |
| `ADCS` | The active local certification authority's `AuditFilter`, where applicable |

- **Automatic backups** cover the changes WELA attempted. Conflicting later changes block the selected restore before any writes. Check for policy changes or restore unaffected groups separately. Interrupted runs require interactive review.
- **Manual snapshots** capture settings WELA can read and restore, including settings already at the recommended values. Restoring one can overwrite subsequent edits. Review the preview before confirming.
- WELA leaves unsupported registry types untouched. It lists skipped settings during the run and shows the count in `-Action ListBackups`. If a setting cannot be read, WELA finishes the remaining work and returns exit code `1`. Restore checks the entire selection before writing.
- WELA saves log size limits in bytes. When restoring an automatic backup, it checks the current setting against the value written by that run, even if the recommended value has since changed.
- WELA restores original registry value types and removes only values originally absent. It keeps registry keys and unrelated values. Export important events separately before reducing a log's size. This backup does not contain event records.
- Keep the original `.before` file and any matching `.after` receipt in `%ProgramData%\WELA-Configure`. WELA uses machine-scoped DPAPI and limits directory access to Administrators and SYSTEM. `configure-iis` and `configure-sacl` have separate backups. Review controls shared between commands before rolling back a policy.

## audit-sacl

Use this command **before and after configuration**. A system access control list (SACL) identifies
which operations on a particular object should be audited. Turning on Registry auditing alone
cannot record a value change on a key that lacks a matching entry.

Run from an elevated 64-bit PowerShell session. The first command only prints results.
The second also writes two CSV reports in the WELA directory. Neither changes audit policy, modifies
SACLs, reads browser file contents or mounts offline user hives.

```powershell
.\WELA.ps1 audit-sacl
.\WELA.ps1 audit-sacl -OutType csv
Import-Csv .\WELA-Sacl-Rules.csv | Where-Object SaclStatus -ne Ready |
    Select-Object Title, SaclStatus, SaclReason
```

- `WELA-Sacl-Targets.csv` lists each inspected object, the required rights, the observed success and
  failure masks, and the effective success audit policy. `Missing` means an audit entry is insufficient.
  `Absent` means the object does not exist. `Offline` indicates an unloaded user hive. `Unknown` means
  WELA could not complete the inspection. WELA ignores stale profile records when the local folder is
  confirmed missing. An inaccessible folder or an unloaded profile is still reported. The Default
  template does not represent a logged-on user.
- `WELA-Sacl-Rules.csv` links each candidate rule to its targets, rights and limitations.
  `PolicyGuid` identifies the audit subcategory that supplied the verified access or alternative event.
  `Ready` requires success auditing in the correct subcategory and matching `Everyone` entries at the
  installed target roots. `Partial` flags a limited mapping or a mix of covered and unverified targets.
  Check `Verified`, `Unverified` and `SaclReason`. For example, a limited autorun rule with all
  installed roots verified counts in `UsableRules.csv`. One offline user hive prevents that credit.
  `PolicyOnly` covers the reviewed LSASS, SCM and ISO rules that require no file or registry SACL.
  `PolicyDisabled` includes failure-only policy. `ManualReview` covers arbitrary paths and other
  unresolved targets. `Unmapped` flags new or changed rule metadata.
  `Alternative` identifies an independent detection path such as Security 5145.
- WELA checks inheritance scope, including separate folder and file flags. Protected descendants,
  application versions, redirected folders, per-user policy exceptions and the actual event fields
  can still affect detection. Verify a benign operation in the Security log before relying on a rule.
  For example, `SetValue` is relevant to [4657](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657).
  The service read rule requires `ReadPermissions` (`READ_CONTROL`) on
  [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663).
- A completed inspection exits with code 0 even if some entries are missing. Code 1 indicates a
  blocked inspection or an invalid invocation. Review the console for failures before using CSVs
  from a previous run. Protect the reports because they contain host paths and user identifiers.

The rule inventory in `config/audit_sacl_rules.csv` records the reviewed
[Hayabusa rules snapshot](https://github.com/Yamato-Security/hayabusa-rules/tree/3616c6d2f84de96136e32c019025d62f8c1ff81b).
Maintainers can check for rule changes, including changed conditions under the same ID, with
`python3 tools/check_sacl_rules.py /path/to/hayabusa-rules`. This offline check requires PyYAML.
Review changed paths, masks and conditions manually before updating the mapping. A Windows
endpoint only needs PowerShell and the WELA config files.

## configure-sacl
`configure-sacl` enables success and failure auditing for File System, Registry and Handle
Manipulation and adds targeted `Everyone` audit entries. Existing entries on other objects
can also start generating events when a subcategory is enabled.

The targets are listed in `config/audit_sacl_targets.json` (`update-rules` downloads the latest list):

| Section | Applies to | If the object is absent |
| --- | --- | --- |
| `registry` | HKLM keys | WELA creates the key, so a later write is audited |
| `registry_existing` | HKLM keys | Skipped |
| `user_registry` | Each user hive and the Default profile | WELA creates the key |
| `user_registry_existing` | Each user hive and the Default profile | Skipped |
| `files` | Machine files and folders | Skipped |
| `user_files` | Paths under each user profile | Skipped |
| `noisy` | Optional high-volume keys and per-user files | Skipped |
| `audit_only` | Specific service keys inspected for direct or inherited rights | Never modified by this section |

The keys in the `*_existing` sections are never created, because for some of them an empty key
changes Windows or sets off other detections. For example, a `Control\MiniNt` key makes Windows
treat the computer as Windows PE and stops event logging, and a `Windows Error Reporting\LocalDumps`
key turns on crash dumps for every process. Older WELA versions don't read these sections, so they
ignore them in an updated config file.

An entry with `"propagation": "NoPropagateInherit"` covers the key and its immediate subkeys only.
WELA uses it on `HKLM\SYSTEM\CurrentControlSet\Control`. This catches values such as
`SafeBoot\AlternateShell`, `Terminal Server\fDenyTSConnections` and a `MiniNt` key created later
without auditing the whole `Control` tree. WELA also uses it on `Services`, which catches new
services and values such as `ImagePath` and `Start` on each service key. Services' `Performance`
and `Config` subkeys are left out because svchost opens them for writing all the time.

WELA expands `*` only at the service name in `Services\*\Parameters`, `Services\*\NetworkProvider`,
`Services\*\Instances` and `Services\*\Parameters\Instances`. The last two templates cover driver
altitude changes in both [minifilter layouts](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver).
WELA also audits `Services\null\Instance`. It installs inheritable `SetValue` auditing on existing
instance roots and verifies those entries before retiring the old tree-wide audit. It never
creates missing service keys. In `SOFTWARE\Classes\*\ShellEx` the asterisk is a literal key.

Service summaries separate added, present, absent, protected and failed keys. During an ordinary
`configure-sacl` run, WELA warns and skips a registry key if Windows denies the audit write.
Run `audit-sacl` to check the resulting coverage. Read, backup and verification failures still
count as errors.

With `-MigrateServiceAuditing`, a denied service write blocks migration unless it concerns
`WdFilter\Parameters`, `WdNisSvc\Parameters` or `WdFilter\Instances` and WELA verifies that
removing the old parent entry would lose no inherited audit coverage.

Read-only inspection never tests a write. For the default service templates,
`ProtectedScope` lists those three known Defender paths separately when readable but missing
the required entry and without an inherited audit to preserve. They contribute no verified
coverage. The rule can be `Ready` for the remaining keys only if at least one is verified and
none are missing or unreadable. Check `SaclReason` for the exceptions. Rerun `configure-sacl`
after installing services so new subkeys are covered.

WELA checks changes to `AutodialDLL` on `WinSock2\Parameters` separately from the WinSock
protocol and namespace catalogs. The default audit covers the value on `Parameters`. It leaves
the high-volume catalog subtrees alone, so the catalog rule can still show `Missing`.

### Upgrading service auditing

Older versions may have enabled auditing throughout `Services` and `WinSock2\Parameters`.
An ordinary run, including `-Auto`, warns and leaves these entries in place even if there
are duplicates. Explicit migration stops if there are multiple identical matches. The two `legacy_only`
entries in `registry` keep older clients working when they download the updated targets.
Current versions skip them. Update the script and its configuration together.

**Review the existing audit entries before migrating.** Windows does not record who added an
entry. A matching entry may be an administrator's policy. If the broad coverage is intentional
or its origin is uncertain, leave it in place. Otherwise, save a copy of the existing SACLs,
then run the following in an elevated PowerShell session.

```powershell
.\WELA.ps1 configure-sacl -MigrateServiceAuditing
.\WELA.ps1 audit-sacl -OutType csv
```

WELA checks the narrower entries before removing either legacy entry. It replaces only exact
matches for the original explicit `Everyone` audits of successful and failed operations.
If a replacement cannot be verified, the old entries stay in place. If removal fails partway
through, WELA attempts to restore the previous rights. Check any reported errors and review
`WELA-Sacl-Targets.csv` and `WELA-Sacl-Rules.csv` before rolling the change out.

Expect bursts of 4657 events when Group Policy applies changed settings, and when software,
printer drivers or certificates are installed. These write to some of the audited keys.

WELA retries a failed profile hive unload once. If the second attempt fails, it reports the
mount, continues with the remaining profiles and service checks, keeps legacy service entries
and exits with an error. Check whether the reported hive is still mounted.

WELA excludes per-user classes in `UsrClass.dat` (per-user COM and shell-open hijacks),
folder-redirected AppData on network shares and mandatory profiles.

### `configure-sacl` command examples
Apply the targets after a confirmation prompt:
```
./WELA.ps1 configure-sacl
```

Apply the targets without a confirmation prompt:
```
./WELA.ps1 configure-sacl -Auto
```

Use `-IncludeNoisy` on a pilot host first. It adds service permission reads, TaskCache,
profile and privacy settings, user shell folders, and reads of existing browser and classic
Teams files. WELA does not read their contents. Check Security log growth and retention
before wider rollout. The switch is additive. Omitting it later **does not remove** existing
entries. Recheck after installing software, adding a user, or replacing a monitored file.
Run `configure-iis` separately to configure the dynamic ASP.NET and WinSxS targets.

```powershell
.\WELA.ps1 configure-sacl -IncludeNoisy
.\WELA.ps1 audit-sacl -OutType csv
```

### Back up and restore file and registry auditing

Run `audit-sacl` before making changes. In an elevated 64-bit PowerShell session, `configure-sacl`
prompts before applying both groups. Use `-Control AuditPolicy` to configure only the three
audit subcategories, or `-Control Sacl` to apply only the object entries. `-IncludeNoisy` and
`-MigrateServiceAuditing` apply only when configuring the `Sacl` group.

Before each write, WELA saves and verifies the original setting under the same local backup ID,
including when you use `-Auto`. If a backup write fails, WELA stops further changes. Keep the
`.backup` file in `%ProgramData%\WELA-SaclAuditing`. WELA uses machine-scoped DPAPI and limits
directory access to Administrators and SYSTEM. Keep the target catalog used for the run as well.
The read-only check, listing backups and cancelling configuration create no backups.

List the IDs on the original computer and replace the example with the ID printed during configuration.

```powershell
.\WELA.ps1 configure-sacl -Action ListBackups
$id = 'WELA-SACL-20261213-090000-0123456789ab'
.\WELA.ps1 configure-sacl -Action Restore -Backup $id
.\WELA.ps1 audit-sacl -OutType csv
```

- Review the listed changes. Press Enter to cancel or type `y` to restore. `-Auto` skips
  confirmation. An interrupted run without a final receipt requires interactive review.
- `-Control AuditPolicy` restores the original success and failure bits for File System,
  Registry and Handle Manipulation where changed. It leaves other subcategories alone.
- `-Control Sacl` restores the original explicit audit entries, including service migration
  changes. Windows manages inherited entries through the parent. WELA can temporarily load
  the same user's offline hive or the Default hive. `audit-sacl` never mounts these hives.
- WELA checks the selected targets before restoring. It skips settings already restored and
  reports deleted files, keys, profiles and targets no longer listed in the local catalog.
  It restores the remaining settings and keeps the backup. If a skipped target still exists,
  review the original catalog before retrying.
- Conflicting changes, redirected paths and read errors block restoration. Check the reported
  target and any changes made by Group Policy. Restore unaffected groups separately if needed.
- **Registry keys created during configuration are kept.** Deleting one could destroy data
  added later. WELA leaves file contents, registry values, ownership and access permissions
  alone. This backup does not cover the separate `configure` command or IIS configuration.

For example, to restore the audit entries while keeping the current Windows audit policy, run
`.\WELA.ps1 configure-sacl -Action Restore -Backup $id -Control Sacl`.

## audit-iis

```powershell
.\WELA.ps1 audit-iis
```

Use `audit-iis` to check the logging that the detections for
**NemesIIS (CVE-2026-142748)** and **IIS2Bleed (CVE-2026-145705)** need on an IIS server, as well as
Kumade's log checks for the **IIS access bypass (CVE-2026-105519)**. The rule sets read different logs:

| Rules | Reads | Needs |
| --- | --- | --- |
| Hayabusa: *IIS Worker Reading ASP.NET Web Administration Page From WinSxS* (SigmaHQ #6747) | Security 4663 | File System success auditing and a ReadData audit entry (SACL) on the WinSxS `aspnet_webadmin` `default.aspx` files |
| Hayabusa: *ASP.NET Auto-Generated Machine Key Registry Access* (SigmaHQ #6750) | Security 4663 | Registry success auditing and a Query Value/Enumerate Subkeys audit entry on the ASP.NET `AutoGenKeys` keys, and on the ASP.NET key in the profile of each application pool that loads its user profile |
| Kumade `sigma-scan` NemesIIS rules | IIS W3C logs | `date`, `time`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `time-taken` and `cs(User-Agent)`. Status and duration help prioritize requests. Confirm execution using independent evidence. |
| Kumade `sigma-scan` IIS2Bleed rules and correlation | IIS W3C logs | `date`, `time`, `c-ip`, `cs-uri-stem`, `sc-status`, `sc-substatus`, `sc-win32-status`, and every request logged (the correlation pairs a 404 with a later 206 from the same client) |
| Kumade `sigma-scan` CVE-2026-105519 rules and correlation | IIS W3C logs | `date`, `time`, `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status` and `cs-username`. The query helps exclude other exploit indicators. A dash in the username column means IIS recorded no username. The application may still have authenticated the client. |

In **Central W3C** mode, WELA also requires `SiteName` (`s-sitename`) for both correlation checks. It keeps requests to different sites in the same log separate. Per-site logs already identify the site by its `W3SVC<n>` folder. WELA includes `cs-method` in both modes for investigating suspicious requests.

### Recommended logging for investigations

`audit-iis` also lists the logging that helps when you investigate a compromised web server. It
appears in a separate **Recommended logging for investigations (DFIR)** section after the detection
rules. No detection rule reads these settings, so they never change a rule's `[READY]` state. Most of
this information cannot be recovered later if IIS did not log it.

| Setting | Why |
| --- | --- |
| Custom field `X-Forwarded-For` (request header) | When `c-ip` identifies a proxy, this header can help trace the client. Only trust addresses added by a known proxy. Clients can supply their own values. |
| `sc-bytes`, `cs-bytes` | Data volume: exfiltration, large uploads, web shells being written. |
| `cs-host` | Which virtual host was targeted on a shared binding, and Host header tricks. |
| `s-ip`, `s-port` | Which binding was hit on servers with several addresses or unusual ports. |
| `cs(Referer)` | Navigation chains. Web shells are usually requested without a referrer. |
| `cs-version` | The HTTP version, a weak client fingerprint. |
| `s-computername` | Identifies the server once logs from several servers are combined. |
| `ETW` in `logTargetW3C`, with the `Microsoft-IIS-Logging/Logs` event log enabled | A copy of every request record in an event log. It survives deletion of the log files and can be forwarded with Windows Event Forwarding. |
| `Microsoft-IIS-Configuration/Operational` event log enabled | Records IIS configuration changes, such as an added native module or handler, a common way to keep access to an IIS server. |

The output uses the IIS names of the fields: `BytesSent`, `BytesRecv`, `Host`, `ServerIP`,
`ServerPort`, `Referer`, `ProtocolVersion` and `ComputerName`. WELA expects both event logs to be
enabled with a maximum size of at least 128 MB, the size its baseline uses for other operational
logs. A custom field that already logs the `X-Forwarded-For` header, or the `HTTP_X_FORWARDED_FOR`
server variable, counts under any name.

- The custom field and the ETW target need IIS 8.5 or later. Central W3C logs cannot include custom
  fields or write to ETW. WELA shows these cases as `[UNSUPPORTED]`, which is not an error. Per-site
  logging supports both, but WELA does not change the central logging mode for you.
- An event log that is not registered on the host is also `[UNSUPPORTED]`.
- If a field named `X-Forwarded-For` logs another source, WELA reports `[BLOCKED]` even when a
  different column records the correct header. WELA preserves both fields.
- `cs(Cookie)` stays off because it is large and contains session tokens. If you need it, add
  `Cookie` to the log fields yourself.

Missing recommendations are `[MISSING]` findings and do not change the exit code. If an event log
cannot be read, WELA shows `[UNKNOWN]` and `audit-iis` exits with `1`.

Run WELA as an administrator. `audit-iis` is read-only. It reports each setting
and explains which prerequisites are missing for each rule. If the IIS web service (`W3SVC`) is
absent, `audit-iis` and `configure-iis` report `[N/A]` and leave the system-wide audit policy unchanged. A stopped
service still counts as installed. If IIS is installed but `appcmd.exe` is unavailable, WELA
reports `[UNKNOWN]` and stops before changing any settings.

## configure-iis

Existing IIS backup IDs still work on the same server. IIS and `configure-sacl` backup IDs are separate.

`configure-iis` lists the planned changes and asks for confirmation unless you pass
`-Auto`. Omitting `-Control` selects all four groups. To limit the changes, specify one or
more names, for example `-Control AuditPolicy,Sacl`. WELA rejects empty names and unknown
arguments before checking the host. Use `audit-iis` to preview the settings. WELA does not support `-WhatIf`.

- `AuditPolicy`: sets `SCENoApplyLegacyAuditPolicy=1`, so that legacy category audit policy cannot
  override subcategory policy, then enables **success** auditing for *File System* and *Registry*.
  WELA preserves failure auditing and checks precedence again before each subcategory change.
  It stops policy changes if it cannot confirm that subcategory settings take precedence.
- `Sacl`: adds one `Everyone` success audit entry to each **existing** `AutoGenKeys` key (and its
  subkeys) and WinSxS `aspnet_webadmin` `default.aspx` file. Only the SACL is written, so the owner,
  DACL and existing audit entries are kept, including on the TrustedInstaller-owned WinSxS files.
  Effective inherited entries count toward coverage. Conditional entries cannot establish coverage
  for everyone. Registry auditing must cover the key itself and propagate to all levels of subkeys.
  WELA never creates missing keys or files.
  `AutoGenKeys` appears only after ASP.NET has started an application pool, so run the command
  again after the first ASP.NET application has run.

  When [`loadUserProfile`](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel/) is enabled,
  ASP.NET can store the key under `HKU\<account SID>\Software\Microsoft\ASP.NET\<version>`.
  For this classic ASP.NET check, WELA skips pools set to **No Managed Code**
  (empty `managedRuntimeVersion`). An idle pool with that setting does not require a loaded
  profile. If a managed pool shares the same account, WELA still checks that account.
  WELA checks each SID once, including custom and built-in service accounts.
  An old `HKLM` key does not exclude the profile. WELA checks value names such as `AutoGenKeyV4`
  without reading the key material.
  If a version subkey contains a matching name, WELA audits the existing `Software\Microsoft\ASP.NET`
  parent and its subkeys.

  WELA never loads a hive. For an existing profile marked `[NOT LOADED]`, request an ASP.NET page
  from the pool and rerun the command while the pool is active. An existing audit entry survives
  unloading. If a pool identity or profile cannot be read, WELA reports `[UNKNOWN]` and continues
  checking the other targets. An account without a profile yet has no profile entry to audit.
- `W3cLogging`: through `appcmd.exe`, adds the missing fields to the site defaults (or to the
  central W3C log in central W3C mode) and to any site with its own log settings, keeps logging in
  W3C format and writes it to a file. It also sets `dontLog=false` and `selectiveLogging=LogAll` on
  the server. WELA then rechecks each affected application and changes only overrides that still
  prevent logging. Inherited settings stay inherited. Existing fields keep their order.
- `DfirLogging`: through `appcmd.exe`, adds the [recommended fields](#recommended-logging-for-investigations)
  to the site defaults (or to the central W3C log), adds `ETW` to `logTargetW3C` and adds an
  `X-Forwarded-For` custom field (`sourceType` `RequestHeader`) to the site defaults. A site with its own
  custom field list does not use the site defaults' custom fields, so WELA adds `X-Forwarded-For` to
  that list. When the lists initially match, WELA rechecks the sites after updating the defaults
  and adds the header only where it is still missing. A site with its own field list or log target
  gets the missing values in its own settings. Sites that inherit a setting keep inheriting it, and existing fields and custom fields
  are kept. It then enables `Microsoft-IIS-Logging/Logs` and `Microsoft-IIS-Configuration/Operational`
  and raises their maximum size to 128 MB. A larger log keeps its size. `W3cLogging` alone does not
  add these settings, and `DfirLogging` alone does not add the fields the rules need.

### Before applying changes

Start with `audit-iis` to see the effective settings for each application. For a one-off check, launch
an elevated PowerShell process with `powershell.exe -NoProfile -File .\WELA.ps1 audit-iis`.
This keeps the privilege WELA enables to read audit entries scoped to that process.

- Check your Group Policy baseline and Security log capacity. Changing audit precedence affects
  the entire machine. Enabling success auditing can generate events for other files and registry
  keys that already have matching audit entries.
- Check free space, retention, log access and downstream parsers before enabling W3C logging for
  all requests. Query strings can contain sensitive values, and changing the format or fields
  can affect log consumers.
- `DfirLogging` adds client addresses (`X-Forwarded-For`), referring pages and host names to the
  logs. Check your privacy requirements. Allow at least 128 MB for each IIS event log.
  IIS writes logs with custom fields to a new file with an `_x` suffix, such as `u_ex261217_x.log`.
- Schedule a maintenance window if you may need to restore IIS. Avoid concurrent configuration
  changes while WELA runs.

### Backup and restore

After confirmation, `configure-iis` saves the original settings **before the first change**, including
when you use `-Auto`. It stops if the backup cannot be verified. `audit-iis`, a cancelled plan and
a run with no pending changes do not create backups. Write down the backup ID and the restore
command WELA prints. Backups are local to the server.

| Group | What WELA can restore |
| --- | --- |
| `AuditPolicy` | The File System and Registry success audit settings and the previous audit precedence value, including an absent value. Failure auditing and unrelated subcategories are left alone. |
| `Sacl` | The original audit entries on the affected files and registry keys. The owner and access permissions are preserved. |
| `W3cLogging` | A native AppCmd backup with the same ID. **[AppCmd restore stops IIS](https://learn.microsoft.com/en-us/iis/get-started/getting-started-with-iis/getting-started-with-appcmdexe)** and restores server-wide IIS configuration, including settings unrelated to logging. |
| `DfirLogging` | WELA restores each event log's enabled state and maximum size in one update. It also restores the AppCmd backup if `DfirLogging` changed IIS settings. |

WELA records which groups actually changed the IIS configuration. If `DfirLogging` changed only
the two Windows event logs, restoring it leaves IIS running and preserves any `W3cLogging` changes.
If both groups changed IIS, selecting either restores the **same server-wide AppCmd backup**.
The restore plan lists both groups together. Older backups treat IIS changes as `W3cLogging`.

From elevated 64-bit PowerShell on the original server, list the IDs and choose the one printed by
the run you want to undo. Replace the example ID with that exact value.

```powershell
.\WELA.ps1 configure-iis -Action ListBackups
$id = 'WELA-20261213-090000-0123456789ab'
.\WELA.ps1 configure-iis -Action Restore -Backup $id
```

Review the list before typing `y`. Pressing Enter cancels the restore. `-Auto` skips the prompt.
To restore **only Windows auditing** without stopping IIS, use the following command instead.

```powershell
.\WELA.ps1 configure-iis -Action Restore -Backup $id -Control AuditPolicy,Sacl
```

An event log restore puts back the exact enabled state and maximum size. It does not delete events
already in the log, so the log file can stay larger than the restored maximum.

WELA compares the selected settings with their original and post-change values before writing.
It skips settings already restored and refuses conflicting changes. A machine-only rollback
does not inspect user profiles. To restore a profile entry, the same SID must be loaded and the
original ASP.NET parent key must still exist. The child values may have changed or disappeared.
If a required profile is unloaded, WELA stops before any writes. Request a page from that pool
and try again. WELA restores profile entries first because AppCmd restarts IIS and can unload them.
If another administrator or
Group Policy changed a setting, review it before proceeding. You can select unaffected groups
separately. After restoring IIS, check service health and test the sites. Run `audit-iis` again to see
which logging prerequisites are now missing.

**Recovery limits.** This is a settings backup. It does not include website content, event log records or
Group Policy objects. WELA refuses IIS writes for shared configuration or external logging sections
that a local AppCmd snapshot cannot cover. Earlier changes can remain after a failure. WELA does
not automatically roll them back. If a run is interrupted before the final record is written,
review the plan interactively and select the Windows groups to recover matching settings. Have
an IIS administrator review the named AppCmd backup before any manual server-wide restore.

Keep the `.before` and `.after` files together in `%ProgramData%\WELA-IisAuditing`. Windows
protects the files with machine-scoped DPAPI and directory permissions for Administrators and
SYSTEM. Keep the matching native backup under `%SystemRoot%\System32\inetsrv\backup` when
IIS settings changed. Retain both locations until you have verified the deployment.

### Application checks and results

`configure-iis` groups the affected applications in the preview. Even when application settings are
the only pending work, WELA asks for confirmation unless you specify `-Auto`. It rechecks each
affected application after any parent changes and names individual failures. For example, a
server with 25 affected applications might produce this summary.

```text
Application request logging:
  Applications checked: 25
  No local change needed: 22
  Application overrides corrected: 3
  Failed: 0
```

These counts cover the affected applications that WELA rechecked. In this example, 22 had the
required settings at recheck time and WELA made no local edits to them. A successful recheck
alone cannot establish whether the application inherited the setting.

WELA reports the following conditions as `[BLOCKED]` and leaves them for an administrator to resolve.

- The IIS **HTTP Logging** role service (`HttpLoggingModule`) is not installed or not enabled. Without
  it IIS writes no site logs at all. Install it with `Install-WindowsFeature Web-Http-Logging` or the
  DISM feature `IIS-HttpLogging`. WELA also checks whether each application enables the module.
  If an application disables it, check that application's `system.webServer/modules` settings.
- Central **binary** logging, which writes no W3C text logs. Changing `centralLogFileMode` changes
  where every site logs, so do it deliberately.
- An application pool keeps its machine keys in its user profile, and that profile is not loaded.
- A custom field named `X-Forwarded-For` already logs a different source.

WELA checks server, site and application settings. Review any [URL-specific logging overrides](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/httplogging/) separately.
WELA rechecks each affected setting before and after writing it and verifies the selected groups
again after configuration.

| Action | Exit code `0` | Exit code `1` |
| --- | --- | --- |
| `audit-iis` | The check completed. Ordinary `[MISSING]` settings are findings to review. | A setting was blocked, unknown or unreadable. |
| `configure-iis` | The selected groups passed verification, no changes were required, or the user declined. | A selected group was blocked, failed or remained incomplete. |
| `configure-iis -Action ListBackups` | WELA listed the local backup IDs. | The backup directory was unavailable or unsafe. |
| `configure-iis -Action Restore` | The selected settings were restored, already matched the originals, or the user declined. | Backup validation, a state check or a restore operation failed. |

`audit-iis` and `configure-iis` exit with `0` when IIS is absent. Invalid arguments produce exit code `1`.

**Interpreting `[READY]`.** WELA verifies logging prerequisites. To validate a registry read,
check Security 4663 for `ObjectType` = `Key` and `AccessList` containing `%%4432` (query value)
or `%%4435` (enumerate subkeys). The event identifies the key without naming the value read.
A profile read has an `ObjectName` such as
`\REGISTRY\USER\<SID>\Software\Microsoft\ASP.NET\4.0.30319.0`. A Hayabusa rule that requires
`AutoGenKey` in `ObjectName` will miss that event. Check the registry path and the process
in the event when validating detection coverage. Audit entries on WinSxS files can be replaced when
Windows services the .NET component, so run `audit-iis` again after updates.

`tests/IisAuditing.Tests.ps1` uses mocked audit policy, SACL and `appcmd` layers. The
`IIS exploit detection auditing` workflow also runs `tests/IisAuditing.Windows.Tests.ps1` on disposable Windows
Server 2022 and 2025 runners under Windows PowerShell 5.1 and PowerShell 7. That test installs IIS
with ASP.NET 4.x, removes the prerequisites, runs `audit-iis` and `configure-iis` twice, collects the
Security 4663 events from reading a WinSxS `default.aspx` and querying `AutoGenKeys` and the W3C log
line for a short-name request, and exercises the public restore command before fixture cleanup.
It also runs an application pool with `loadUserProfile=true`, checks the audit entry on the keys in
its profile and the 4663 event from `reg.exe`, and confirms that WELA blocks restoration while
the profile is unloaded. It reloads the profile through IIS before verifying rollback.
For `DfirLogging`, it checks the recommended fields, the `X-Forwarded-For` custom field, the ETW
target and both event logs after `configure-iis`, and finds a request's `X-Forwarded-For` value in the
W3C log line and in a `Microsoft-IIS-Logging/Logs` event. It also adds and removes a test handler and
finds the change in `Microsoft-IIS-Configuration/Operational`.

#### IIS command examples
Check what is missing:
```
./WELA.ps1 audit-iis
```

Configure everything, with a confirmation prompt:
```
./WELA.ps1 configure-iis
```

Configure only the IIS W3C logging, without a prompt:
```
./WELA.ps1 configure-iis -Control W3cLogging -Auto
```

Configure only the recommended logging for investigations, with a confirmation prompt:
```
./WELA.ps1 configure-iis -Control DfirLogging
```

## update-rules
#### `update-rules` command examples
Update WELA's Sigma rules config files:  
```
./WELA.ps1 update-rules
```

WELA downloads all four files before replacing any of them. If a download fails, `update-rules` exits with code `1` and leaves the existing configuration files unchanged.
With the single-file `WELA.ps1`, `update-rules` saves the files in a `config` folder next to the script, and WELA uses them instead of the built-in copies.
