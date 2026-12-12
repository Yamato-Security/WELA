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

The default action, `Audit`, is read-only. It lists each setting as `[OK]`, `[MISSING]`, `[BLOCKED]`
or `[UNKNOWN]`, then shows each rule as `[READY]`, `[MISSING]` (with what is missing) or `[N/A]`,
for example when IIS is not installed. Run it elevated: audit policy and audit entries can only be
read by an administrator.

`-IisAuditAction Configure` lists the planned changes, asks for confirmation (unless `-Auto` is
given) and then adds only what is missing. `-IisAuditControl` limits it to one or more of three groups:

- `AuditPolicy`: sets `SCENoApplyLegacyAuditPolicy=1`, so that legacy category audit policy cannot
  override subcategory policy, then enables **success** auditing for *File System* and *Registry*.
  Failure auditing is left as it is. An unexpected `SCENoApplyLegacyAuditPolicy` value is left alone,
  and then the subcategories are not changed either.
- `Sacl`: adds one `Everyone` success audit entry to each **existing** `AutoGenKeys` key (and its
  subkeys) and WinSxS `aspnet_webadmin` `default.aspx` file. Only the SACL is written, so the owner,
  DACL and existing audit entries are kept, including on the TrustedInstaller-owned WinSxS files.
  Missing keys and files are never created, and hosts without IIS get no audit entries.
  `AutoGenKeys` appears only after ASP.NET has started an application pool, so run the command
  again after the first ASP.NET application has run.
- `W3cLogging`: through `appcmd.exe`, adds the missing fields to the site defaults (or to the
  central W3C log in central W3C mode) and to any site with its own log settings, keeps logging in
  W3C format and writes it to a file. It also sets `dontLog=false` and `selectiveLogging=LogAll` on
  the server and on any application that overrides them. Existing fields keep their order. An IIS
  configuration backup named `WELA-<timestamp>` is made before the first IIS change, and the
  command prints how to restore it (`appcmd restore backup <name>`).

Two states are reported as `[BLOCKED]` and left alone, because fixing them changes more than logging fields:

- The IIS **HTTP Logging** role service (`HttpLoggingModule`) is not installed or not enabled. Without
  it IIS writes no site logs at all. Install it with `Install-WindowsFeature Web-Http-Logging` or the
  DISM feature `IIS-HttpLogging`. GitHub's hosted Windows images, for example, ship IIS without it.
- Central **binary** logging, which writes no W3C text logs. Changing `centralLogFileMode` changes
  where every site logs, so do it deliberately.

Before each write, the setting is read again, and afterwards it is read back. A second run changes
nothing. The command exits with `1` when a setting could not be read or changed, or is blocked.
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
