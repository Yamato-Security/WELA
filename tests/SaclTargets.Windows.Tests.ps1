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
function Run([string]$Label, [string]$Script) {
    $out = & $engine -NoLogo -NoProfile -NonInteractive -File $Script configure-sacl -Auto 2>&1 | Out-String
    $out | Set-Content -LiteralPath (Join-Path $root "$Label.txt") -Encoding UTF8
    return $out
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
$neverCreate = @('SYSTEM\CurrentControlSet\Control\MiniNt', 'SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps',
                 'SOFTWARE\Microsoft\Office test', 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls')
$mustStayAbsent = @($neverCreate | Where-Object { -not (Exists $_) })
$neverCreate | ForEach-Object { "$_ present before: $(Exists $_)" } | Set-Content -LiteralPath (Join-Path $root 'preflight.txt') -Encoding UTF8
Assert ($mustStayAbsent -contains 'SYSTEM\CurrentControlSet\Control\MiniNt') 'Control\MiniNt is absent on the runner (event logging works).'

$scd = [System.Security.AccessControl.RegistryRights]'SetValue,CreateSubKey,Delete'
function BroadServicesRule { @(AuditRules 'SYSTEM\CurrentControlSet\Services' | Where-Object { -not $_.IsInherited -and $_.RegistryRights -eq $scd -and $_.InheritanceFlags -eq 'ContainerInherit' -and $_.PropagationFlags -eq 'None' }) }
if ($PreviousWelaDir) {
    # 1) WELA 2.2.0 with its own targets: this is what hosts configured from main have today,
    #    including the audit entry on the whole Services tree.
    $null = Run 'previous-own-config' (Join-Path $PreviousWelaDir 'WELA.ps1')
    Assert ((BroadServicesRule).Count -eq 1) 'WELA 2.2.0 audits the whole Services tree (the entry this version removes).'
    Assert (@(AuditRules 'SYSTEM\CurrentControlSet\Services\W32Time\Config' | Where-Object { $_.IsInherited }).Count) 'With WELA 2.2.0, W32Time\Config inherits the Services audit entry.'

    # 2) WELA 2.2.0 with the new targets must ignore registry_existing rather than create those keys.
    $old = Join-Path $repo 'WELA.previous.ps1'
    Copy-Item -LiteralPath (Join-Path $PreviousWelaDir 'WELA.ps1') -Destination $old
    try { $null = Run 'previous' $old } finally { Remove-Item -LiteralPath $old }
    foreach ($k in $mustStayAbsent) { Assert (-not (Exists $k)) "The previous configure-sacl did not create $k from the new targets." }
    Assert (-not @(AuditRules 'SYSTEM\CurrentControlSet\Control').Count) 'The previous configure-sacl ignored the registry_existing section.'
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

# Services: the whole-tree entry is gone and the narrower entries replace it.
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
Assert ($first -match '\[OK\] HKLM:\\SYSTEM\\CurrentControlSet\\Services\\\*\\Parameters : \d+ added') 'Wildcard targets print one summary line.'
if ($PreviousWelaDir) { Assert ($first -match 'removed the old audit entry') 'configure-sacl reports that it removed the old Services entry.' }

# Background volume: registry object-access events written while the runner sits idle.
$quietStart = Get-Date
Start-Sleep -Seconds 120
$quiet = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4656, 4657, 4663; StartTime = $quietStart } -ErrorAction SilentlyContinue | ForEach-Object {
    $x = [xml]$_.ToXml(); $d = @{ Id = $_.Id }; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }; [pscustomobject]$d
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
             'SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient')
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

$second = Run 'repeat' $wela
Assert (-not @($second -split "`r?`n" | Where-Object { $_ -match '^\[OK\] HK' }).Count) 'A second run adds no registry audit entries.'
Assert (-not @($second -split "`r?`n" | Where-Object { $_ -match '^\[ERROR\]' }).Count) 'A second run reports no errors.'

$summary = foreach ($label in 'configure', 'repeat') {
    $text = Get-Content -Raw -LiteralPath (Join-Path $root "$label.txt")
    [pscustomobject]@{ Run = $label; OK = ([regex]::Matches($text, '(?m)^\[OK\]')).Count; Skipped = ([regex]::Matches($text, '(?m)^\[SKIPPED\]')).Count; Errors = ([regex]::Matches($text, '(?m)^\[ERROR\]')).Count }
}
$summary | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "PASS: $script:count native configure-sacl assertions (4657 events: $($hits.Count))."
exit 0
