# Command Usage
## audit-settings
The `audit-settings` command checks the Windows event log audit policy settings and compares them with the recommended settings from [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), and [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` indicates the number of [Sigma rules](https://github.com/SigmaHQ/sigma) that can detect events within that category.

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

#### `configure` command examples
Apply Yamato Security's recommended settings (with confirmation prompt before changing settings):
```
./WELA.ps1 configure -Baseline YamatoSecurity
```

Apply Australian Signals Directorate's recommended settings without confirmation prompt:
```
./WELA.ps1 configure -Baseline ASD -auto
```

## iis-auditing
The `iis-auditing` command checks, and optionally configures, the logging that the detections for
**NemesIIS (CVE-2026-142748)** and **IIS2Bleed (CVE-2026-145705)** need on an IIS server.
The two rule sets read different logs:

| Rules | Reads | Needs |
| --- | --- | --- |
| Hayabusa: *IIS Worker Reading ASP.NET Web Administration Page From WinSxS* (SigmaHQ #6747) | Security 4663 | File System success auditing and a ReadData audit entry (SACL) on the WinSxS `aspnet_webadmin` `default.aspx` files |
| Hayabusa: *ASP.NET Auto-Generated Machine Key Registry Access* (SigmaHQ #6750) | Security 4663 | Registry success auditing and a Query Value/Enumerate Subkeys audit entry on the ASP.NET `AutoGenKeys` keys |
| Kumade `sigma-scan` NemesIIS rules | IIS W3C logs | `date`, `time`, `cs-uri-stem`, `cs-uri-query` |
| Kumade `sigma-scan` IIS2Bleed rules and correlation | IIS W3C logs | `date`, `time`, `c-ip`, `cs-uri-stem`, `sc-status`, `sc-substatus`, `sc-win32-status`, and every request logged (the correlation pairs a 404 with a later 206 from the same client) |

Run WELA as an administrator. The default action, `Audit`, is read-only. It reports each setting
and explains which prerequisites are missing for each rule. If the IIS web service (`W3SVC`) is
absent, both actions report `[N/A]` and leave the system-wide audit policy unchanged. A stopped
service still counts as installed. If IIS is installed but `appcmd.exe` is unavailable, WELA
reports `[UNKNOWN]` and stops before changing any settings.

`-IisAuditAction Configure` lists the planned changes and asks for confirmation unless you pass
`-Auto`. Omitting `-IisAuditControl` selects all three groups. To limit the changes, specify one or
more names, for example `-IisAuditControl AuditPolicy,Sacl`. WELA rejects empty names and unknown
arguments before checking the host. Use `Audit` to preview the settings. WELA does not support `-WhatIf`.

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
- `W3cLogging`: through `appcmd.exe`, adds the missing fields to the site defaults (or to the
  central W3C log in central W3C mode) and to any site with its own log settings, keeps logging in
  W3C format and writes it to a file. It also sets `dontLog=false` and `selectiveLogging=LogAll` on
  the server. WELA then rechecks each affected application and changes only overrides that still
  prevent logging. Inherited settings stay inherited. Existing fields keep their order. An IIS
  configuration backup named `WELA-<timestamp>` is made before the first IIS change, and the
  command prints how to restore it (`appcmd restore backup <name>`).

### Before applying changes

Start with `Audit` to see the effective settings for each application. For a one-off check, launch
an elevated PowerShell process with `powershell.exe -NoProfile -File .\WELA.ps1 iis-auditing`.
This keeps the privilege WELA enables to read audit entries scoped to that process.

- Check your Group Policy baseline and Security log capacity. Changing audit precedence affects
  the entire machine. Enabling success auditing can generate events for other files and registry
  keys that already have matching audit entries.
- Check free space, retention, log access and downstream parsers before enabling W3C logging for
  all requests. Query strings can contain sensitive values, and changing the format or fields
  can affect log consumers.
- Record the original Windows audit policy and SACLs separately. An IIS backup covers IIS
  configuration only. A failure can leave earlier changes in place. [Restoring an IIS
  backup](https://learn.microsoft.com/en-us/iis/get-started/getting-started-with-iis/getting-started-with-appcmdexe)
  stops IIS and reverts server-wide configuration, including unrelated changes made since the backup.

### Application checks and results

`Configure` groups the affected applications in the preview. Even when application settings are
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

WELA checks server, site and application settings. Review any [URL-specific logging overrides](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/httplogging/) separately.
WELA rechecks each affected setting before and after writing it and verifies the selected groups
again after configuration.

| Action | Exit code `0` | Exit code `1` |
| --- | --- | --- |
| `Audit` | The check completed. Ordinary `[MISSING]` settings are findings to review. | A setting was blocked, unknown or unreadable. |
| `Configure` | The selected groups passed verification, no changes were required, or the user declined. | A selected group was blocked, failed or remained incomplete. |

Both actions exit with `0` when IIS is absent and `1` for invalid arguments or missing prerequisites such as `appcmd.exe` on an IIS host.

Security 4663 records the key but not which value was read, and the Hayabusa rules match only
`w3wp.exe`, `powershell.exe`, `pwsh.exe` and `reg.exe`. These settings make the events and log lines
possible; they do not prove that a rule matched. Audit entries on WinSxS files can be replaced when
Windows services the .NET component, so run `iis-auditing` again after updates.

`tests/IisAuditing.Tests.ps1` uses mocked audit policy, SACL and `appcmd` layers. The
`iis-auditing` workflow also runs `tests/IisAuditing.Windows.Tests.ps1` on disposable Windows
Server 2022 and 2025 runners under Windows PowerShell 5.1 and PowerShell 7. That test installs IIS
with ASP.NET 4.x, removes the prerequisites, runs `Audit` and `Configure` twice, collects the
Security 4663 events from reading a WinSxS `default.aspx` and querying `AutoGenKeys` and the W3C log
line for a short-name request, and then restores everything it changed.

#### `iis-auditing` command examples
Check what is missing:
```
./WELA.ps1 iis-auditing
```

Configure everything, with a confirmation prompt:
```
./WELA.ps1 iis-auditing -IisAuditAction Configure
```

Configure only the IIS W3C logging, without a prompt:
```
./WELA.ps1 iis-auditing -IisAuditAction Configure -IisAuditControl W3cLogging -Auto
```

## update-rules
#### `update-rules` command examples
Update WELA's Sigma rules config files:  
```
./WELA.ps1 update-rules
```
