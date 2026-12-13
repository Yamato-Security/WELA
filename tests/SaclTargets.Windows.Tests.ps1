# End-to-end configure-sacl test for a disposable GitHub-hosted Windows runner. It applies the
# targets, checks selected SACLs and keys that must never be created, collects Security 4657 events
# for writes to newly covered keys and checks that a second run changes nothing.
# -PreviousWelaDir holds WELA.ps1 and config/ from WELA 2.2.0 (before registry_existing existed).
param([switch]$AllowDisposableAuditWrite, [string]$PreviousWelaDir)
$ErrorActionPreference = 'Stop'
if (-not $AllowDisposableAuditWrite -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Explicit opt-in on a disposable GitHub-hosted Windows runner is required.' }
$repo = Split-Path $PSScriptRoot -Parent
$wela = Join-Path $repo 'WELA.ps1'
$engine = (Get-Process -Id $PID).Path
$root = Join-Path $env:RUNNER_TEMP ('wela-sacl-targets-' + [guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory $root
$script:count = 0
function Assert($Value, [string]$Message) { if (-not $Value) { throw "FAILED: $Message" }; $script:count++ }
function Run([string]$Label, [string]$Script, [switch]$Migrate) {
    $options = @()
    if ($Migrate) { $options += '-MigrateServiceAuditing' }
    $out = & $engine -NoLogo -NoProfile -NonInteractive -File $Script configure-sacl -Auto @options 2>&1 | Out-String
    $out | Set-Content -LiteralPath (Join-Path $root "$Label.txt") -Encoding UTF8
    if ($LASTEXITCODE -ne 0) {
        $out -split "\r?\n" | Where-Object { $_ -match '^\[(ERROR|WARN)\]' } | Write-Host
        throw "$Label failed (exit $LASTEXITCODE). See $Label.txt."
    }
    return $out
}
function RunBackup([string]$Label, [string]$Script, [string[]]$Options, [int]$Expected = 0) {
    $text = & $engine -NoLogo -NoProfile -NonInteractive -File $Script configure-sacl @Options 2>&1 | Out-String
    $result = $LASTEXITCODE
    $text | Set-Content -LiteralPath (Join-Path $root "$Label.txt") -Encoding UTF8
    if ($result -ne $Expected) { throw "$Label exited $result. $($text -split '\r?\n' | Select-Object -Last 10)" }
    return $text
}
function BackupId([string]$Text) {
    if ($Text -notmatch 'Verified backup: (WELA-SACL-\d{8}-\d{6}-[a-f0-9]{12})') { throw 'Missing verified SACL backup.' }
    return $Matches[1]
}
function Key([string]$Sub) {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { return $base.OpenSubKey($Sub) } finally { $base.Close() }
}
function Exists([string]$Sub) { $k = Key $Sub; if ($k) { $k.Close(); return $true }; return $false }
function AuditRules([string]$Sub) {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $rk = $base.OpenSubKey($Sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree, [System.Security.AccessControl.RegistryRights]::ReadPermissions)
    try {
        $sec = $rk.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Audit)
        return @($sec.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' })
    } finally { $rk.Close(); $base.Close() }
}
function Events([datetime]$Since, [scriptblock]$Match) {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4657; StartTime = $Since } -ErrorAction SilentlyContinue | ForEach-Object {
        $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }; [pscustomobject]$d
    } | Where-Object $Match)
}
$null = Add-Type -Namespace WelaFixture -Name Priv -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint acc, out IntPtr tok);
[DllImport("advapi32.dll", SetLastError=true)] static extern bool LookupPrivilegeValue(string host, string name, out long luid);
[DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool dis, ref TP np, uint len, IntPtr prev, IntPtr rl);
[DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] struct TP { public uint Count; public uint Low; public int High; public uint Attr; }
public static bool Enable(string p) { IntPtr t; long l; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out t) || !LookupPrivilegeValue(null, p, out l)) return false;
  TP tp = new TP(); tp.Count = 1; tp.Low = (uint)(l & 0xFFFFFFFF); tp.High = (int)(l >> 32); tp.Attr = 2; return AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero) && System.Runtime.InteropServices.Marshal.GetLastWin32Error() == 0; }
'@
Assert ([WelaFixture.Priv]::Enable('SeSecurityPrivilege')) 'The fixture can read SACLs.'

# Keys whose creation changes Windows. Those absent now must still be absent after every run.
$neverCreate = @('SYSTEM\CurrentControlSet\Control\MiniNt', 'SYSTEM\CurrentControlSet\Services\null\Instance',
                 'SYSTEM\CurrentControlSet\Services\W32Time\Instances','SYSTEM\CurrentControlSet\Services\W32Time\Parameters\Instances',
                 'SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps',
                 'SOFTWARE\Microsoft\Office test', 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls')
$mustStayAbsent = @($neverCreate | Where-Object { -not (Exists $_) })
$neverCreate | ForEach-Object { "$_ present before: $(Exists $_)" } | Set-Content -LiteralPath (Join-Path $root 'preflight.txt') -Encoding UTF8
Assert ($mustStayAbsent -contains 'SYSTEM\CurrentControlSet\Control\MiniNt') 'Control\MiniNt is absent on the runner (event logging works).'

$scd = [System.Security.AccessControl.RegistryRights]'SetValue,CreateSubKey,Delete'
function BroadServicesRule { @(AuditRules 'SYSTEM\CurrentControlSet\Services' | Where-Object { -not $_.IsInherited -and $_.RegistryRights -eq $scd -and $_.InheritanceFlags -eq 'ContainerInherit' -and $_.PropagationFlags -eq 'None' }) }
if ($PreviousWelaDir) {
    # Start with a fresh old client and updated data. An existing broad entry
    # from a previous run would hide a missing target in the new configuration.
    $old = Join-Path $repo 'WELA.previous.ps1'
    Copy-Item -LiteralPath (Join-Path $PreviousWelaDir 'WELA.ps1') -Destination $old
    try { $null = Run 'previous' $old } finally { Remove-Item -LiteralPath $old }
    foreach ($k in $mustStayAbsent) { Assert (-not (Exists $k)) "The previous configure-sacl did not create $k from the new targets." }
    Assert (-not @(AuditRules 'SYSTEM\CurrentControlSet\Control').Count) 'The previous configure-sacl ignored the registry_existing section.'
    Assert (@(BroadServicesRule).Count -eq 1) 'WELA 2.2.0 with updated data still audits Services.'
    Assert (@(AuditRules 'SYSTEM\CurrentControlSet\Services\WinSock2\Parameters' | Where-Object { -not $_.IsInherited -and [int]$_.RegistryRights -eq 6 -and $_.InheritanceFlags -eq 'ContainerInherit' }).Count -eq 1) 'An older client retains WinSock2 coverage.'
    $null = Run 'previous-own-config' (Join-Path $PreviousWelaDir 'WELA.ps1')
    Assert (@(AuditRules 'SYSTEM\CurrentControlSet\Services\W32Time\Config' | Where-Object { $_.IsInherited }).Count) 'With WELA 2.2.0, W32Time\Config inherits the Services audit entry.'
}

$first = Run 'configure' $wela
$errors = @($first -split "`r?`n" | Where-Object { $_ -match '^\[ERROR\]' })
Assert (-not $errors.Count) "configure-sacl reports no errors:`n$($errors -join "`n")"
Assert ($first -match 'not present on this host \(not created\)') 'Absent keys in registry_existing are reported, not created.'
foreach ($k in $mustStayAbsent) { Assert (-not (Exists $k)) "configure-sacl did not create $k." }

# Control: one level deep only.
$control = @(AuditRules 'SYSTEM\CurrentControlSet\Control' | Where-Object { -not $_.IsInherited })
Assert ($control.Count -ge 1 -and @($control | Where-Object { $_.PropagationFlags -eq 'NoPropagateInherit' -and $_.InheritanceFlags -eq 'ContainerInherit' -and ($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::SetValue) }).Count) 'Control has a SetValue audit entry limited to its immediate subkeys.'
Assert (@(AuditRules 'SYSTEM\CurrentControlSet\Control\CrashControl' | Where-Object { $_.IsInherited }).Count) 'An immediate subkey of Control inherits the audit entry.'
$grandchild = 'SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
Assert (-not @(AuditRules $grandchild | Where-Object { $_.IsInherited }).Count) 'Deeper Control subkeys do not inherit it.'
Assert (@(AuditRules 'SOFTWARE\Microsoft\Netsh' | Where-Object { -not $_.IsInherited -and ($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::SetValue) }).Count) 'A new existing-only target gets an explicit SetValue audit entry.'
Assert (@(AuditRules 'SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs' | Where-Object { -not $_.IsInherited -and ($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::SetValue) }).Count) 'A TrustedInstaller-owned key (KnownDLLs) gets its audit entry without WRITE_DAC.'
Assert (@(AuditRules 'SAM' | Where-Object { ($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::QueryValues) }).Count) 'HKLM\SAM handle requests are audited.'

# Existing policies survive ordinary -Auto runs, including an administrator
# policy indistinguishable from earlier WELA defaults. Migration is opt-in.
Assert ($first -notmatch '\\Classes\\\*\\ShellEx\\[^:]+ : \d+ added') 'No file class wildcard expansion.'
if ($PreviousWelaDir) {
    Assert (@(BroadServicesRule).Count -eq 1 -and $first -match '-MigrateServiceAuditing') 'Default setup keeps legacy service auditing and explains migration.'
    Assert (@(AuditRules 'SYSTEM\CurrentControlSet\Services\WinSock2\Parameters' | Where-Object { -not $_.IsInherited -and [int]$_.RegistryRights -eq 6 -and $_.InheritanceFlags -eq 'ContainerInherit' }).Count) 'Default setup keeps the legacy WinSock2 entry.'
}
$upgrade = Run 'upgrade' $wela -Migrate
if ($PreviousWelaDir) {
    Assert (([regex]::Matches($upgrade, 'replaced the old audit entry')).Count -eq 2) 'The explicit upgrade retires exactly the two old entries.'
}

# The whole-tree entry is gone and the narrower entries replace it.
$svc = 'SYSTEM\CurrentControlSet\Services'
function Inherited([string]$Sub) { @(AuditRules $Sub | Where-Object { $_.IsInherited }).Count }
function Explicit([string]$Sub) { @(AuditRules $Sub | Where-Object { -not $_.IsInherited -and ($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::SetValue) }).Count }
Assert (-not (BroadServicesRule).Count) 'The audit entry on the whole Services tree was removed.'
Assert (@(AuditRules $svc | Where-Object { -not $_.IsInherited -and $_.RegistryRights -eq $scd -and $_.PropagationFlags -eq 'NoPropagateInherit' }).Count -eq 1) 'Services is audited one level deep.'
Assert (Inherited "$svc\W32Time") 'A service key inherits the Services audit entry (ImagePath, Start, ObjectName).'
Assert (-not (Inherited "$svc\W32Time\Config")) 'W32Time\Config no longer inherits an audit entry.'
$perf = @('BITS', 'Dnscache', 'ESENT', 'MSDTC', 'LSM') | ForEach-Object { "$svc\$_\Performance" } | Where-Object { Exists $_ } | Select-Object -First 1
Assert ($perf -and -not (Inherited $perf)) "A service Performance key ($perf) no longer inherits an audit entry."
Assert (Explicit "$svc\LanmanServer\Parameters") 'Services\*\Parameters expands to existing keys, e.g. LanmanServer\Parameters (ServiceDll, shares).'
Assert (Explicit "$svc\LanmanWorkstation\NetworkProvider") 'Services\*\NetworkProvider expands to existing keys.'
Assert (Explicit "$svc\WinSock2\Parameters") 'WinSock2\Parameters (AutodialDLL) is covered by Services\*\Parameters.'
Assert (-not @(AuditRules "$svc\WinSock2\Parameters" | Where-Object { -not $_.IsInherited -and $_.InheritanceFlags -eq 'ContainerInherit' }).Count) 'The old inherited WinSock2\Parameters entry was removed.'
Assert (-not (Inherited "$svc\WinSock2\Parameters\Protocol_Catalog9")) 'The WinSock catalog keys no longer inherit an audit entry.'
Assert (Inherited "$svc\W32Time\TimeProviders\NtpClient") 'Time provider keys inherit the TimeProviders audit entry.'
Assert (Inherited "$svc\EventLog\Application") 'Event log keys inherit the EventLog audit entry.'
$source = (Key "$svc\EventLog\Application").GetSubKeyNames() | Select-Object -First 1
Assert (-not (Inherited "$svc\EventLog\Application\$source")) "Event source keys (EventLog\Application\$source) do not inherit it."
Assert ($first -match '\[(OK|WARN)\] HKLM:\\SYSTEM\\CurrentControlSet\\Services\\\*\\Parameters : \d+ added') 'Wildcard targets print one summary line.'

# Background volume: registry object-access events written while the runner sits idle.
$quietStart = Get-Date
Start-Sleep -Seconds 120
$quietEnd = Get-Date
# Get-WinEvent can round a DateTime in FilterHashtable down to the second.
# The last few migration operations can then look like idle activity. Check
# event timestamps at full precision, including the entire 120-second window.
Write-Host "Idle interval: $($quietStart.ToString('o')) through $($quietEnd.ToString('o'))"
$quiet = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4656, 4657, 4663; StartTime = $quietStart.AddSeconds(-1) } -ErrorAction SilentlyContinue |
    Where-Object { $_.TimeCreated -ge $quietStart -and $_.TimeCreated -lt $quietEnd } | ForEach-Object {
    $x = [xml]$_.ToXml(); $d = @{ Id = $_.Id; TimeCreated = $_.TimeCreated.ToString('o'); RecordId = $_.RecordId }; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }; [pscustomobject]$d
} | Where-Object { $_.ObjectType -eq 'Key' })
$top = $quiet | Group-Object Id, ObjectName, ProcessName | Sort-Object Count -Descending | Select-Object -First 20 Count, Name
$top | Format-Table -AutoSize | Out-String -Width 400 | Set-Content -LiteralPath (Join-Path $root 'quiet-window.txt') -Encoding UTF8
$quiet | Select-Object Id, ObjectName, ObjectValueName, ProcessName, AccessMask | Export-Csv -LiteralPath (Join-Path $root 'quiet-events.csv') -NoTypeInformation -Encoding UTF8
Write-Host "Registry object-access events in a 120-second idle window: $($quiet.Count)"
$top | Format-Table -AutoSize | Out-String -Width 400 | Write-Host
$svcEvents = @($quiet | Where-Object { $_.ObjectName -match '\\Services(\\|$)' })
$busy = @($svcEvents | Where-Object { $_.ObjectName -match '\\Services\\[^\\]+\\Performance$|\\Services\\W32Time\\Config(\\|$)|\\WinSock2\\Parameters\\(Protocol|NameSpace)_Catalog' })
Write-Host "Services tree events in the idle window: $($svcEvents.Count) (Performance, W32Time\Config and WinSock catalogs: $($busy.Count))"
Assert (-not $busy.Count) 'No idle-window events from Services\*\Performance, W32Time\Config or the WinSock catalogs.'

# Benign writes to newly covered keys produce the Security 4657 events the rules read.
$since = (Get-Date).AddSeconds(-2)
$probes = @('SOFTWARE\Microsoft\Netsh', 'SYSTEM\CurrentControlSet\Control\CrashControl', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Ports',
             'SYSTEM\CurrentControlSet\Services\W32Time', 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
             'SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient', 'SYSTEM\CurrentControlSet\Services\WinSock2\Parameters')
foreach ($p in $probes) {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($p, $true)
    try { $k.SetValue('WelaSaclProbe', 'probe'); $k.DeleteValue('WelaSaclProbe') } finally { $k.Close() }
}
$deadline = (Get-Date).AddSeconds(60)
do {
    Start-Sleep -Seconds 3
    $hits = @(Events $since { $_.ObjectValueName -eq 'WelaSaclProbe' })
    $missing = @($probes | Where-Object { $p = $_; -not @($hits | Where-Object { $_.ObjectName -like "*\$($p -replace '^SYSTEM\\CurrentControlSet', 'SYSTEM\ControlSet00?')" -or $_.ObjectName -like "*\$p" }).Count })
} while ($missing.Count -and (Get-Date) -lt $deadline)
$hits | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'events.json') -Encoding UTF8
Assert (-not $missing.Count) "Security 4657 recorded writes to every probe key. Missing: $($missing -join ', ')"

foreach ($name in 'WdFilter','WdNisSvc') {
    if ($first.Contains("[WARN] HKLM:\$svc\$name\Parameters : Windows denied")) {
        Assert ($first -match '\[WARN\] [^\r\n]+\\\*\\Parameters : [^\r\n]+[1-9]\d* protected') 'A protected target is included in a warning summary.'
    }
}
$idsBeforeRepeat = RunBackup 'list-pre-repeat' $wela @('-Action','ListBackups')
$second = Run 'repeat' $wela -Migrate
Assert (-not @($second -split "`r?`n" | Where-Object { $_ -match '^\[OK\] HK' }).Count) 'A second run adds no registry audit entries.'
Assert (-not @($second -split "`r?`n" | Where-Object { $_ -match '^\[ERROR\]' }).Count) 'A second run reports no errors.'

# Exercise the public read-only command and both CSVs. A protected object may
# legitimately yield exit 1. It must still be reported as Unknown, never as covered.
$beforeControl = @(AuditRules 'SYSTEM\CurrentControlSet\Control' | ForEach-Object { $_.RegistryRights.ToString() + '/' + $_.PropagationFlags.ToString() })
$beforeMounts = @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -like 'WELA_*' })
$idsBefore = RunBackup 'list' $wela @('-Action','ListBackups')
Assert ($idsBefore -ceq $idsBeforeRepeat -and $second -notmatch 'Verified backup') 'No rollback ID for a repeat run with only denied writes.'
Assert ($idsBefore.Contains((BackupId $first))) 'Original configuration has a listed rollback ID.'
$check = & $engine -NoLogo -NoProfile -NonInteractive -File $wela audit-sacl -OutType csv 2>&1 | Out-String
$checkExit = $LASTEXITCODE
$check | Set-Content -LiteralPath (Join-Path $root 'audit-sacl.txt') -Encoding UTF8
Assert ((RunBackup 'list-after-audit' $wela @('-Action','ListBackups')) -ceq $idsBefore) 'Read-only audit did not create or change any backup IDs.'
Assert ($check -match 'SACL reports saved' -and $check -notmatch '\[ERROR\]') "Verification produces reports: $check"
$targetRows = @(Import-Csv (Join-Path $repo 'WELA-Sacl-Targets.csv'))
$ruleRows = @(Import-Csv (Join-Path $repo 'WELA-Sacl-Rules.csv'))
foreach ($name in 'WdFilter','WdNisSvc') {
    $label = "HKLM:\$svc\$name\Parameters"
    if ($first.Contains("[WARN] $label : Windows denied")) {
        Assert (@($targetRows | Where-Object { $_.Object -eq $label -and $_.Sacl -eq 'ProtectedScope' -and -not ([int]$_.SuccessMask -band 2) }).Count -eq 1) "Protected key $label has no false coverage."
    }
}
$dll = @($ruleRows | Where-Object Id -like '7d12e91a-*')
$exceptions = @($targetRows | Where-Object { $_.Sacl -eq 'ProtectedScope' -and $_.Key -eq "HKLM:\$svc\*\Parameters" })
Assert ($dll.Count -eq 1 -and $dll[0].SaclStatus -eq 'Ready' -and [int]$dll[0].Verified -gt 0 -and [int]$dll[0].Unverified -eq 0 -and [int]$dll[0].ProtectedScope -eq $exceptions.Count) 'ServiceDll is verified on the applicable keys, with protected exceptions listed separately.'
foreach ($excluded in $exceptions) {
    Assert ($dll[0].SaclReason.Contains($excluded.Object)) "Rule report identifies $($excluded.Object)."
}
$instanceKeys = @("HKLM:\$svc\*\Instances","HKLM:\$svc\*\Parameters\Instances","HKLM:\$svc\null\Instance")
$driverExceptions = @($targetRows | Where-Object { $_.Key -in $instanceKeys -and $_.Sacl -eq 'ProtectedScope' })
foreach ($row in $driverExceptions) {
    Assert ($row.Object -eq "HKLM:\$svc\WdFilter\Instances" -and $first.Contains("[WARN] $($row.Object) : Windows denied")) 'Only a denied Defender instance key was excluded from the driver template.'
}
$installedInstances = @($targetRows | Where-Object { $_.Key -in $instanceKeys -and $_.Sacl -notin 'Absent','ProtectedScope' })
Assert ($installedInstances.Count -gt 0) 'At least one instance subtree was present for migration.'
foreach ($row in $installedInstances) {
    $entries = @(AuditRules $row.Object.Substring(6) | Where-Object {
        -not $_.IsInherited -and $_.InheritanceFlags -eq 'ContainerInherit' -and $_.PropagationFlags -eq 'None' -and
        ($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::SetValue)
    })
    Assert ($row.Sacl -eq 'Present' -and $entries.Count -gt 0) "An explicit, inheritable SetValue entry survived migration on $($row.Object)."
}
Assert (@($ruleRows | Where-Object { $_.Id -like '42144fcb-*' -and $_.SaclStatus -eq 'Ready' -and [int]$_.ProtectedScope -eq $driverExceptions.Count }).Count -eq 1) 'Installed minifilter instance trees keep Sysmon altitude auditing after migration.'
Write-Host "Verified instance roots after migration: $($installedInstances.Count). ServiceDll verified: $($dll[0].Verified), exceptions: $($exceptions.Count)."
$blocked = @($targetRows | Where-Object { $_.Sacl -eq 'Unknown' -or $_.Policy -eq 'Unknown' })
Assert ($checkExit -eq [int]($blocked.Count -gt 0)) 'The exit code distinguishes blocked inspection from missing entries.'
$afterControl = @(AuditRules 'SYSTEM\CurrentControlSet\Control' | ForEach-Object { $_.RegistryRights.ToString() + '/' + $_.PropagationFlags.ToString() })
$afterMounts = @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -like 'WELA_*' })
Assert (($beforeControl -join ',') -eq ($afterControl -join ',') -and ($beforeMounts -join ',') -eq ($afterMounts -join ',')) 'Inspection leaves the Control SACL and mounted hives unchanged.'
foreach ($k in $mustStayAbsent) { Assert (-not (Exists $k)) "Verification did not create $k." }
$netsh = @($targetRows | Where-Object Key -eq 'HKLM:\SOFTWARE\Microsoft\Netsh')
Assert ($netsh.Count -eq 1 -and $netsh[0].Sacl -eq 'Present' -and $netsh[0].Policy -eq 'Success') 'A verified Netsh target has both policy and SACL.'
Assert (@($ruleRows | Where-Object { $_.Title -like '*Netsh*' -and $_.SaclStatus -eq 'Ready' }).Count -gt 0) 'The verified key reaches the rule report.'
Assert (@($targetRows | Where-Object { $_.Group -eq 'noisy' -and $_.Key -like '*\Services' -and $_.Sacl -eq 'Missing' }).Count -eq 1) 'Default configuration does not set high-volume service read auditing.'
Assert (@($ruleRows | Where-Object { $_.Id -like 'd190940*' -and $_.SaclStatus -eq 'Missing' }).Count -eq 1) 'The read rule is not credited for service writes.'
Assert (@($ruleRows | Where-Object { $_.Id -like '0ea8157*' -and $_.SaclStatus -eq 'Ready' }).Count -eq 1) 'Direct AutodialDLL changes are audited.'
Assert (@($ruleRows | Where-Object { $_.Id -like 'e06345a*' -and $_.SaclStatus -eq 'Missing' }).Count -eq 1) 'Direct WinSock changes do not certify catalog descendants.'
Write-Host "Read-only check: $($targetRows.Count) targets, $($ruleRows.Count) rules, $($blocked.Count) blocked reads."
$ruleRows | Group-Object SaclStatus | Select-Object Count,Name | Format-Table | Out-String | Write-Host

# Recheck the public baseline command, including the OR fallback for shared event IDs.
$baselineLog = & $engine -NoLogo -NoProfile -NonInteractive -File $wela audit-settings -Baseline YamatoSecurity -OutType table 2>&1 | Out-String
$baselineExit = $LASTEXITCODE
$baselineLog | Set-Content -LiteralPath (Join-Path $root 'audit-settings.txt') -Encoding UTF8
Assert ($baselineExit -eq 0 -and $baselineLog -match 'Audit check result saved') 'The baseline audit exports the real report.'
$usable = @(Import-Csv (Join-Path $repo 'UsableRules.csv') | Where-Object SaclStatus)
$unusable = @(Import-Csv (Join-Path $repo 'UnusableRules.csv') | Where-Object SaclStatus)
Assert (($usable.Count + $unusable.Count) -eq $ruleRows.Count) 'The two exports account for every object access rule.'
Assert (-not @($usable | Where-Object { $_.SaclStatus -notin 'Ready','Alternative','Partial','PolicyOnly' -or $_.SourceStatus -in 'unsupported','deprecated' }).Count) 'UsableRules includes only supported rules with verified scopes, independent events or policy-only requirements.'
$limitedIds = @($ruleRows | Where-Object { $_.SaclStatus -eq 'Partial' -and [int]$_.Verified -gt 0 -and [int]$_.Unverified -eq 0 -and $_.SourceStatus -notin 'unsupported','deprecated' } | ForEach-Object Id)
Assert ($limitedIds.Count -gt 0 -and -not @($usable | Where-Object { $_.SaclStatus -eq 'Partial' -and ($_.id -notin $limitedIds -or -not $_.SaclReason) }).Count) 'Only fully verified limited scopes count as usable and retain the reason.'
Assert (-not @($unusable | Where-Object { $_.id -in $limitedIds }).Count) 'No fully verified active scope is excluded just for a limitation.'
Assert (@($ruleRows | Where-Object SaclStatus -eq PolicyOnly).Count -eq 5) 'Five non-file/registry candidates keep their subcategory checks.'
Assert (@($usable | Where-Object title -like '*Netsh*').Count -gt 0) 'Netsh is usable under the baseline.'
Assert (@($unusable | Where-Object { $_.id -like 'd190940*' -and $_.SaclStatus -eq 'Missing' }).Count -eq 1) 'Enabling both subcategories cannot hide a missing read entry.'
$baselineRows = @(Import-Csv (Join-Path $repo 'WELA-Audit-Result.csv'))
$sourceRules = @(Get-Content -LiteralPath (Join-Path $repo 'config/security_rules.json') -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })
# A shared 4663 ID must never give Kernel Object credit for a Registry or File System rule.
$kernel = @($baselineRows | Where-Object SubCategory -eq 'Kernel Object')
$kernelIds = @($sourceRules | Where-Object { $_.subcategory_guids -contains '0CCE921F-69AE-11D9-BED3-505054503030' } | ForEach-Object { $_.id })
$otherKernel = @(Import-Csv (Join-Path $repo 'UsableRules.csv') | Where-Object {
    $_.id -in $kernelIds -and (-not $_.SaclStatus -or ($_.SaclStatus -eq 'PolicyOnly' -and $kernel[0].CurrentSetting -ne 'No Auditing'))
})
Assert ($kernel.Count -eq 1 -and [int]$kernel[0].UsableRuleCount -eq $otherKernel.Count) 'Kernel Object receives no credit for unrelated SACL rules.'
Write-Host "Audit exports: $($usable.Count) usable, $($unusable.Count) unavailable object access rules."

# Exercise the CLI switch with an isolated key instead of turning on every busy
# service, browser and profile target on the runner.
$mini = Join-Path $root 'fixture-codex'
$null = New-Item -ItemType Directory -Path (Join-Path $mini 'config') -Force
$fixtureScript = Join-Path $mini 'WELA.ps1'
Copy-Item -LiteralPath $wela -Destination $fixtureScript
$noCatalog = RunBackup 'missing-catalog' $fixtureScript @('-Control','Sacl','-Auto') 1
Assert ($noCatalog -match 'audit_sacl_targets.json' -and $noCatalog -match 'WELA.ps1 update-rules' -and $noCatalog -match 'reinstall') 'Missing target catalog gives recovery steps before configuration.'
$subKey = 'SOFTWARE\WelaSacl-' + [guid]::NewGuid().ToString('N')
$missingKey = $subKey + '-absent'
@{
    # Deliberately omit all user sections. No profile or hive is needed.
    registry_existing = @(@{ path = "HKLM:\$missingKey"; rights = @('SetValue'); inherit = $false })
    noisy = @{
        registry_existing = @(
            @{ path = "HKLM:\$subKey"; rights = @('ReadPermissions'); inherit = $false }
            @{ path = "HKLM:\$missingKey"; rights = @('ReadPermissions'); inherit = $false }
        )
    }
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $mini 'config/audit_sacl_targets.json') -Encoding UTF8
[Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($subKey).Close()
try {
    $invalid = & $engine -NoLogo -NoProfile -NonInteractive -File $fixtureScript configure-sacl -Auto -MigrateServiceAuditing 2>&1 | Out-String
    Assert ($LASTEXITCODE -eq 1 -and $invalid -match 'Incomplete service migration plan' -and $invalid -notmatch 'Enabling Object Access') 'An incomplete migration plan is refused before touching policy.'
    $fixtureDefault = Run 'fixture-default' $fixtureScript
    Assert (-not @(AuditRules $subKey | Where-Object { -not $_.IsInherited }).Count) 'The optional key is untouched by default.'
    $opt = & $engine -NoLogo -NoProfile -NonInteractive -File $fixtureScript configure-sacl -Auto -IncludeNoisy 2>&1 | Out-String
    $opt | Set-Content -LiteralPath (Join-Path $root 'fixture-opt-in.txt') -Encoding UTF8
    Assert ($opt -match 'Optional targets' -and $opt -notmatch '\[ERROR\]') "Opt-in reports the volume warning and completes: $opt"
    Assert (@(AuditRules $subKey | Where-Object { -not $_.IsInherited -and ([int]$_.RegistryRights -band 0x20000) }).Count -gt 0) 'Opt-in sets the requested read right.'
    Assert (-not (Exists $missingKey)) 'Opt-in does not create absent keys.'
    Assert (($fixtureDefault + $opt) -notmatch 'Enumerating user profiles') 'A machine-only catalog never opens offline user hives.'
    $optId = BackupId $opt
    $optRestore = RunBackup 'opt-restore' $fixtureScript @('-Action','Restore','-Backup',$optId,'-Auto')
    Assert ($optRestore -match 'Verified the selected settings' -and -not @(AuditRules $subKey | Where-Object { -not $_.IsInherited }).Count) 'Restore includes optional keys without a second opt-in.'
} finally {
    [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($subKey)
}

. $wela help 6>$null
# Real native stderr under Stop must reach the exit-code handler on 5.1 and 7.
& {
    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $true
    $retry = @{ Count=0 }
    function Start-Sleep($Milliseconds) { if ($Milliseconds -eq 500) { $retry.Count++ } }
    $message = ''
    try { Close-WelaSaclProfile ('WELA_' + [guid]::NewGuid().ToString('N')) }
    catch { $message = $_.Exception.Message }
    Assert ($retry.Count -eq 1 -and $message -match 'Could not unload hive') 'A failed native unload retries exactly once under Stop.'
    $badHive = Join-Path $root 'bad-hive-codex'
    $null = New-Item -ItemType Directory -Path $badHive
    [IO.File]::WriteAllText((Join-Path $badHive 'NTUSER.DAT'), 'Not a registry hive')
    $message = ''
    try { $null = Open-WelaSaclProfile ([pscustomobject]@{ Sid='TestProfile'; Loaded=$false; Path=$badHive }) }
    catch { $message = $_.Exception.Message }
    Assert ($message -match 'Cannot load profile TestProfile' -and $ErrorActionPreference -eq 'Stop' -and $PSNativeCommandUseErrorActionPreference) 'A failed load identifies the profile and preserves the caller preferences.'
}

# The user-file code path must preserve access permissions and produce a real
# Security 4663 for a benign read. No browser or user data is accessed.
& {
    $null = Enable-WelaPrivilege -Privileges 'SeSecurityPrivilege'
    $probeName = 'wela-' + [guid]::NewGuid().ToString('N') + '.txt'
    $probe = Join-Path $root $probeName
    Set-Content -LiteralPath $probe -Value 'probe'
    $before = (Get-Acl -LiteralPath $probe).Sddl
    $fixture = [pscustomobject]@{ files = @([pscustomobject]@{ path = $probe; inherit = $false; rights = @('ReadData'); note = 'Read probe' }) }
    $objects = @(Get-WelaSaclObjects (Get-WelaSaclDefinitions $fixture))
    Assert ($objects.Count -eq 1 -and -not $objects[0].Status) 'A local regular file can be inspected.'
    $journal = New-WelaSaclBackup
    try { Set-WelaSaclFiles $objects $journal }
    finally { Complete-WelaSaclBackup $journal }
    $acl = (Get-WelaIisSaclChange $objects[0])
    Assert ($acl.Before -and $acl.Before -ceq $acl.After) 'The file audit entry is idempotent.'
    Assert ((Get-Acl -LiteralPath $probe).Sddl -eq $before) 'The owner, group and DACL remain unchanged.'
    Assert ((Get-WelaIisAuditPolicyMask $WelaIisFileSystemGuid) -band 1) 'File System success auditing is enabled.'
    $start = (Get-Date).AddSeconds(-5)
    $null = [IO.File]::ReadAllBytes($probe)
    $until = (Get-Date).AddSeconds(35)
    do {
        Start-Sleep -Seconds 2
        $records = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4656,4663; StartTime = $start } -ErrorAction SilentlyContinue | ForEach-Object {
            $x = [xml]$_.ToXml()
            $fields = @{ Id = $_.Id }
            foreach ($d in $x.Event.EventData.Data) { $fields[$d.Name] = [string]$d.'#text' }
            if ($fields.ObjectName -like "*\$probeName") { [pscustomobject]$fields }
        })
        # Windows may log a device name in place of the runner's drive letter.
        $reads = @($records | Where-Object { $_.Id -eq 4663 -and [int]$_.ProcessId -eq $PID -and $_.AccessList -match '%%4416' })
    } while (-not $reads.Count -and (Get-Date) -lt $until)
    $records | Select-Object Id,ObjectName,ProcessId,AccessMask,AccessList | Format-List | Out-String | Write-Host
    if (-not $reads.Count) {
        Write-Host "Probe process $PID, drive $([IO.DriveInfo]::new([IO.Path]::GetPathRoot($probe)).DriveFormat)"
        Read-WelaIisSaclAces $objects[0] | Format-Table | Out-String | Write-Host
        Get-WelaSaclPolicies | Out-String | Write-Host
        Get-WelaIisPrecedence | Out-String | Write-Host
    }
    Assert ($reads.Count -gt 0) 'The read probe generated Security 4663 with FILE_READ_DATA.'
}

# Remove only throwaway targets created by this test. An absent registry key
# reaches the native SACL reader, whereas an absent file is found during expansion.
& {
    $configPath = Join-Path $mini 'config/audit_sacl_targets.json'
    $keptKey = 'SOFTWARE\WelaSurviving-' + [guid]::NewGuid().ToString('N')
    $goneKey = 'SOFTWARE\WelaRemoved-' + [guid]::NewGuid().ToString('N')
    $goneFile = Join-Path $root 'removed-target.txt'
    [IO.File]::WriteAllText($goneFile, 'test')
    foreach ($k in $keptKey,$goneKey) { [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($k).Close() }
    try {
        @{
            registry_existing = @(foreach ($k in $keptKey,$goneKey) { @{path="HKLM:\$k"; rights=@('SetValue'); inherit=$false} })
            files = @(@{path=$goneFile; rights=@('ReadData'); inherit=$false})
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $configPath -Encoding UTF8
        $installed = RunBackup 'missing-targets-setup' $fixtureScript @('-Control','Sacl','-Auto')
        $undo = @('-Action','Restore','-Backup',(BackupId $installed),'-Auto')
        Assert ((Explicit $keptKey) -and (Explicit $goneKey)) 'Both disposable registry keys received audit entries.'
        [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($goneKey)
        [IO.File]::Delete($goneFile)
        $hidden = "$configPath.test"
        [IO.File]::Move($configPath, $hidden)
        try {
            $blocked = RunBackup 'restore-missing-catalog' $fixtureScript $undo 1
            Assert ($blocked -match 'WELA.ps1 update-rules' -and (Explicit $keptKey)) 'A missing catalog blocks SACL restore with recovery steps.'
        } finally { [IO.File]::Move($hidden, $configPath) }
        $restored = RunBackup 'restore-missing-targets' $fixtureScript $undo
        Assert ($restored.Contains($goneKey) -and $restored.Contains($goneFile) -and $restored -match 'Skipped 2 target') 'Both disappeared targets are reported.'
        Assert (-not (Explicit $keptKey) -and -not (Exists $goneKey) -and -not [IO.File]::Exists($goneFile)) 'Remaining audit entries are restored without recreating anything.'
        Assert ((RunBackup 'restore-missing-repeat' $fixtureScript $undo) -match 'Nothing to restore') 'A repeated restore with missing targets is idempotent.'
    } finally {
        foreach ($k in $keptKey,$goneKey) { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($k, $false) }
    }
}

# Round-trip a file, a newly provisioned key and all policy masks. The test
# deliberately edits the new registry key AFTER the backup. Restore must never
# remove this value, owner, file contents or access permissions.
& {
    $probe = Join-Path $root 'rollback.txt'
    [IO.File]::WriteAllText($probe, 'unchanged')
    $permissions = (Get-Acl -LiteralPath $probe).Sddl
    $probeTarget = [pscustomobject]@{ NativeType = 1; NativeName = $probe }
    $beforeFile = Get-WelaExplicitSaclImage (ConvertTo-WelaIisSaclImage (Read-WelaIisRawSacl $probeTarget))
    $key = 'SOFTWARE\WelaRoundTrip-' + [guid]::NewGuid().ToString('N')
    $fixture = @{
        registry = @(@{ path = "HKLM:\$key"; rights = @('SetValue'); inherit = $true })
        files = @(@{ path = $probe; rights = @('ReadData'); inherit = $false })
    }
    $configPath = Join-Path $mini 'config/audit_sacl_targets.json'
    $fixture | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $configPath -Encoding UTF8
    $mask = @{ 'File System' = 0; 'Registry' = 1; 'Handle Manipulation' = 2 }
    try {
        foreach ($k in $mask.Keys) { Set-WelaSaclPolicyMask $k $mask[$k] }
        $run = Run 'roundtrip' $fixtureScript
        $id = BackupId $run
        $argsRestore = @('-Action','Restore','-Backup',$id,'-Auto')
        Assert ($run.Contains("configure-sacl -Action Restore -Backup $id")) 'The restore command can be copied as printed.'
        foreach ($k in $mask.Keys) { Assert ((Get-WelaIisAuditPolicyMask $WelaSaclWriteGuids[$k]) -eq 3) "$k now audits both outcomes." }
        Assert ((Run 'roundtrip-noop' $fixtureScript) -notmatch 'Verified backup:') 'Idempotent configuration creates no new backup.'
        $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($key, $true)
        try { $rk.SetValue('KeepMe', 'after') } finally { $rk.Close() }
        $protectedPath = Join-Path (Get-WelaBackupDirectory -Sacl) "$id.backup"
        $good = [IO.File]::ReadAllBytes($protectedPath)
        try {
            # Drop the last record at a frame boundary to model a process
            # stopped after a write but before the receipt was committed.
            $position = 0
            while ($position -lt $good.Length) {
                $lastRecord = $position
                $position += 4 + [BitConverter]::ToInt32($good, $position)
            }
            [IO.File]::WriteAllBytes($protectedPath, [byte[]]$good[0..($lastRecord - 1)])
            $interrupted = RunBackup 'interrupted' $fixtureScript $argsRestore 1
            Assert ($interrupted -match 'interactive review' -and (Explicit $key)) 'A valid but interrupted journal cannot be restored with -Auto.'
            $bad = $good.Clone()
            $bad[50] = $bad[50] -bxor 1
            [IO.File]::WriteAllBytes($protectedPath, $bad)
            $rejected = RunBackup 'tampered' $fixtureScript $argsRestore 1
            Assert ($rejected -match 'Nothing was changed' -and (Explicit $key)) 'Tampering with a protected backup blocks restore.'
        } finally { [IO.File]::WriteAllBytes($protectedPath, $good) }
        $edit = Get-WelaIisSaclChange ([pscustomobject]@{ NativeType = 1; NativeName = $probe; Flags = 192; Mask = 2 })
        Assert ($edit.Before -cne $edit.After) 'The test edit adds another explicit file audit entry.'
        try {
            Set-WelaIisSaclImage $probeTarget $edit.After
            $stale = RunBackup 'later-file-edit' $fixtureScript $argsRestore 1
            Assert ($stale -match 'post-change state' -and (Explicit $key)) 'A later file audit change blocks registry restore before the first write.'
        } finally { Set-WelaIisSaclImage $probeTarget $edit.Before }
        Set-WelaSaclPolicyMask 'Registry' 2
        $refusal = RunBackup 'stale' $fixtureScript $argsRestore 1
        Assert ($refusal -match 'post-change state' -and (Explicit $key) -and (Get-WelaIisAuditPolicyMask $WelaIisFileSystemGuid) -eq 3) 'A later edit blocks all selected groups before the first write.'
        $partial = RunBackup 'sacl-only' $fixtureScript ($argsRestore + @('-Control','Sacl'))
        Assert ($partial -match 'Verified the selected settings' -and (Get-WelaIisAuditPolicyMask $WelaIisRegistryGuid) -eq 2) 'Selective SACL restore leaves policy intact.'
        Assert ((Get-WelaExplicitSaclImage (ConvertTo-WelaIisSaclImage (Read-WelaIisRawSacl $probeTarget))) -ceq $beforeFile) 'File SACL restored.'
        Assert ((Get-Acl -LiteralPath $probe).Sddl -ceq $permissions -and [IO.File]::ReadAllText($probe) -ceq 'unchanged') 'File permissions and contents preserved.'
        Assert (-not (Explicit $key) -and [Microsoft.Win32.Registry]::GetValue("HKEY_LOCAL_MACHINE\$key",'KeepMe',$null) -ceq 'after') 'New audit entry removed without deleting the key or its data.'
        Set-WelaSaclPolicyMask 'Registry' 3
        $full = RunBackup 'restore-all' $fixtureScript $argsRestore
        Assert ($full -match 'Verified the selected settings') 'Remaining groups restored.'
        foreach ($k in $mask.Keys) { Assert ((Get-WelaIisAuditPolicyMask $WelaSaclWriteGuids[$k]) -eq $mask[$k]) "$k restored both original bits." }
        Assert ((RunBackup 'restore-repeat' $fixtureScript $argsRestore) -match 'Nothing to restore') 'Restore is idempotent.'
        $only = RunBackup 'config-sacl-only' $fixtureScript @('-Control','Sacl','-Auto')
        Assert ((Explicit $key) -and (Get-WelaIisAuditPolicyMask $WelaIisRegistryGuid) -eq 1) 'Configuring only entries leaves audit policy alone.'
        $null = RunBackup 'undo-entries' $fixtureScript @('-Action','Restore','-Backup',(BackupId $only),'-Auto')
        $policyOnly = RunBackup 'config-policy-only' $fixtureScript @('-Control','AuditPolicy','-Auto')
        Assert (-not (Explicit $key) -and (Get-WelaIisAuditPolicyMask $WelaIisRegistryGuid) -eq 3) 'Configuring only audit policy leaves entries alone.'
        $null = RunBackup 'undo-policy' $fixtureScript @('-Action','Restore','-Backup',(BackupId $policyOnly),'-Control','AuditPolicy','-Auto')
        Assert ((Get-WelaIisAuditPolicyMask $WelaIisRegistryGuid) -eq 1) 'Policy-only restore preserves the previous success bit.'
    } finally {
        foreach ($k in $mask.Keys) { Set-WelaSaclPolicyMask $k 3 }
        if (Exists $key) { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($key) }
    }
}

if ($PreviousWelaDir) {
    $undoUpgrade = RunBackup 'undo-upgrade' $wela @('-Action','Restore','-Backup',(BackupId $upgrade),'-Auto')
    Assert ($undoUpgrade -match 'Verified the selected settings' -and @(BroadServicesRule).Count -eq 1) 'Rolling back migration reinstates broad Services auditing.'
    Assert (@(AuditRules "$svc\WinSock2\Parameters" | Where-Object { -not $_.IsInherited -and [int]$_.RegistryRights -eq 6 -and $_.InheritanceFlags -eq 'ContainerInherit' }).Count -eq 1) 'Restores WinSock2 despite changes inherited from Services.'
}
$undoFirst = RunBackup 'undo-configure' $wela @('-Action','Restore','-Backup',(BackupId $first),'-Auto')
Assert ($undoFirst -match 'Verified the selected settings' -and -not (Explicit 'SYSTEM\CurrentControlSet\Control')) 'The full catalog can be rolled back.'
$finalMounts = @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -like 'WELA_*' })
Assert (($finalMounts -join ',') -eq ($beforeMounts -join ',')) 'No temporary profile mounts remain after restore.'

$summary = foreach ($label in 'configure', 'upgrade', 'repeat') {
    $text = Get-Content -Raw -LiteralPath (Join-Path $root "$label.txt")
    [pscustomobject]@{ Run = $label; OK = ([regex]::Matches($text, '(?m)^\[OK\]')).Count; Skipped = ([regex]::Matches($text, '(?m)^\[SKIPPED\]')).Count; Errors = ([regex]::Matches($text, '(?m)^\[ERROR\]')).Count }
}
$summary | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "PASS: $script:count native configure-sacl assertions (4657 events: $($hits.Count))."
exit 0
