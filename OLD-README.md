<div align="center">
 <p>
    <img alt="WELA Logo" src="screenshots/WELA-Logo.png" width="20%">
  <h1>
   WELA (Windows Event Log Auditor) ゑ羅
  </h1>
<div align="center">
 [ <b>English</b> ] | [<a href="OLD-README-Japanese.md">日本語</a>]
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


# About WELA
**WELA (Windows Event Log Analyzer, ゑ羅)** is a tool for auditing Windows event log settings.
Windows event logs are a vital source of information for Digital Forensics and Incident Response (DFIR), providing visibility into system activity and security events.
**Unfortunately, default configurations often lead to problems such as limited log retention, insufficient audit policies, and blind spots that reduce detection capability**.
WELA helps uncover these weaknesses and offers practical recommendations to improve audit settings and enhance security visibility.
WELA also assesses log configurations **based on real-world Sigma rule coverage**, allowing users to evaluate what can or cannot be detected under current the settings.


# Companion Projects

* [EnableWindowsLogSettings](https://github.com/Yamato-Security/EnableWindowsLogSettings): Yamato Security's Windows Event Log Configuration Guide.
* [EventLog-Baseline-Guide](https://github.com/Yamato-Security/EventLog-Baseline-Guide): A tool to visualize detection gaps in Sigma rules and major guides.
* [WELA-RulesGenerator](https://github.com/Yamato-Security/WELA-RulesGenerator): A tool for generating WELA's Sigma rule-related config files.

# Table of Contents

- [About WELA](#about-wela)
- [Companion Projects](#companion-projects)
- [Table of Contents](#table-of-contents)
- [Screenshots](#screenshots)
  - [Startup Help Menu](#startup-help-menu)
  - [audit-settings (terminal output)](#audit-settings-terminal-output)
  - [audit-settings (GUI)](#audit-settings-gui)
  - [audit-settings (table)](#audit-settings-table)
  - [audit-settings (mitre-attack-navigator)](#audit-settings-mitre-attack-navigator)
  - [audit-filesize](#audit-filesize)
  - [configure](#configure)
- [Features](#features)
- [Prerequisites](#prerequisites)
- [Downloads](#downloads)
- [Running WELA](#running-wela)
- [Command List](#command-list)
- [Command Usage](#command-usage)
  - [audit-settings](#audit-settings)
    - [`audit-settings` command examples](#audit-settings-command-examples)
  - [audit-filesize](#audit-filesize-1)
    - [`audit-filesize` command examples](#audit-filesize-command-examples)
  - [configure](#configure-1)
      - [`configure` command examples](#configure-command-examples)
  - [update-rules](#update-rules)
      - [`update-rules` command examples](#update-rules-command-examples)
- [Other Windows Event Log Audit Settings Related Resources](#other-windows-event-log-audit-settings-related-resources)
- [Contributions](#contributions)
- [Bug Submission](#bug-submission)
- [License](#license)
- [Contributors](#contributors)
- [Acknowledgements](#acknowledgements)
- [Twitter](#twitter)

# Screenshots

## Startup Help Menu
![WELA Startup](screenshots/startup.png)

## audit-settings (terminal output)
![WELA Stdout](screenshots/stdout.png)
## audit-settings (GUI)
![WELA GUI](screenshots/gui.png)

## audit-settings (table)
![WELA Table](screenshots/table.png)

## audit-settings (mitre-attack-navigator)
![WELA Mitre Attack Navigator](screenshots/mitre.png)

## audit-filesize
![WELA FileSize](screenshots/filesize.png)

## configure
![WELA Configure](screenshots/configure.png)

# Features
- Auditing Windows event log audit policy settings.
- Checking **based on the major Windows event log audit configuration guidelines**.
- Checking Windows event log audit settings based on **real-world Sigma rule detectability**.
- Auditing of Windows event log file sizes and suggestions for the recommended size.
- Setting recommended Windows event log audit policy and file sizes.

# Prerequisites
* Windows PowerShell 5.1 or PowerShell Core
* Running PowerShell with Administrator privileges

# Downloads

Please download the latest stable version of WELA from the [Releases](https://github.com/Yamato-Security/wela/releases) page.

# Running WELA
1. Unzip the [release zip file](https://github.com/Yamato-Security/wela/releases), or copy the single-file `WELA.ps1`. The zip keeps the config files in a `config` folder, so PowerShell script block logging records only the script. The single file has the config built in, and each run logs the whole 1.7 MB file.
2. Open PowerShell with **Administrator privileges**.
3. `./WELA.ps1 help` to run WELA and see the help usage.

# Command List
- `audit-settings`: Check Windows event log audit policy settings.
- `audit-filesize`: Check Windows event log file size.
- `configure`: Configure recommended Windows event log audit policy and file size.
- `update-rules`: Update WELA's Sigma rules config files.

# Command Usage
## audit-settings
The `audit-settings` command checks the Windows event log audit policy settings and compares them with the recommended settings from [Yamato Security](https://github.com/Yamato-Security/EnableWindowsLogSettings), [Microsoft(Sever/Client)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations), and [Australian Signals Directorate (ASD)](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding).
`RuleCount` indicates the number of [Sigma rules](https://github.com/SigmaHQ/sigma) that can detect events within that category.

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

## update-rules
#### `update-rules` command examples
Update WELA's Sigma rules config files:  
```
./WELA.ps1 update-rules
```

WELA downloads all four files before replacing any of them. If a download fails, `update-rules` exits with code `1` and leaves the existing configuration files unchanged.

# Other Windows Event Log Audit Settings Related Resources

* [A Data-Driven Approach to Windows Advanced Audit Policy – What to Enable and Why](https://www.splunk.com/en_us/blog/security/windows-audit-policy-guide.html)
* [Audit Policy Recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations)
* [Configure audit policies for Windows event logs](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection)
* [EnableWindowsLogSettings](https://github.com/Yamato-Security/EnableWindowsLogSettings)
* [Windows event logging and forwarding](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)
* [mdecrevoisier/Windows-auditing-baseline](https://github.com/mdecrevoisier/Windows-auditing-baseline)
* [palantir/windows-event-forwarding](https://github.com/palantir/windows-event-forwarding/tree/master/group-policy-objects)

# Contributions

We would love any form of contribution.
Pull requests are the best, but feature requests notifying us of bugs, etc... through issues are also very welcome.

At the least, **if you like our tools and resources, then please give us a star on GitHub and show your support!**

# Bug Submission

* Please submit any bugs you find [here.](https://github.com/Yamato-Security/wela/issues/new?assignees=&labels=bug&template=bug_report.md&title=%5Bbug%5D)
* This project is currently actively maintained, and we are happy to fix any bugs reported.

# License

* WELA is released under the [MIT License](https://opensource.org/licenses/MIT).

# Contributors

* Fukusuke Takahashi (core developer)
* Zach Mathis (project leader, tool design, testing, etc...) (@yamatosecurity)

# Acknowledgements

* [Australian Cyber Security Centre: Windows event logging and forwarding](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-monitoring/windows-event-logging-and-forwarding)
* [Microsoft: Advanced security auditing FAQ](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/advanced-security-auditing-faq)
* [SigmaHQ](https://github.com/SigmaHQ/sigma)

# Twitter

You can receive the latest news about WELA, rule updates, other Yamato Security tools, etc... by following us on Twitter at [@SecurityYamato](https://twitter.com/SecurityYamato).