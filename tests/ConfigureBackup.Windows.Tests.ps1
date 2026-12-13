# End-to-end test on disposable runners only. Both engines use the same
# machine-protected store. No registry contents or backups are uploaded.
param([switch]$AllowDisposableAuditWrite)
$ErrorActionPreference = 'Stop'
if (-not $AllowDisposableAuditWrite -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Explicit opt-in on a disposable GitHub-hosted Windows runner is required.'
}
$wela = Join-Path $PSScriptRoot '../WELA.ps1'
. $wela help 6>$null
$current = (Get-Process -Id $PID).Path
$other = if ($PSVersionTable.PSEdition -eq 'Desktop') { (Get-Command pwsh.exe).Source } else { (Get-Command powershell.exe).Source }
$script:count = 0
function Assert($Value,$Message) {
    if (-not $Value) { throw "FAILED: $Message" }
    $script:count++
}
function Run-Config($Engine,[string[]]$Options,[int]$Expected=0) {
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $result = & $Engine -NoProfile -NonInteractive -File $wela configure @Options 2>&1 | Out-String
    if ($LASTEXITCODE -ne $Expected) { throw "Unexpected exit $LASTEXITCODE for $Options. $result" }
    return $result
}
function Backup-ID($Text) {
    if ($Text -notmatch 'Verified backup: (WELA-CONFIG-\d{8}-\d{6}-[a-f0-9]{12})') { throw "Missing backup ID. $Text" }
    return $Matches[1]
}
function Capture-Settings {
    $settings=@{}
    foreach ($t in (Get-WelaBaselineTargets $WelaConfigControls)) {
        $v = Get-WelaBaselineValue $t
        if ($null -ne $v) { $settings[$t.Key] = $v }
    }
    return $settings
}
function Assert-Same($Prior) {
    $observed = Capture-Settings
    Assert ($Prior.Count -eq $observed.Count) 'Same set of applicable controls.'
    foreach ($name in $Prior.Keys) { Assert ($observed[$name] -ceq $Prior[$name]) "State mismatch for $name." }
}
function Get-FixtureKey {
    [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames')
}

$original = Capture-Settings
if (-not (Get-WelaBackupDirectory -Baseline -AllowMissing)) {
    Assert ((Run-Config $current @('-Action','ListBackups')) -match 'No configure backups found') 'Listing an empty store is allowed.'
    Assert (-not (Get-WelaBackupDirectory -Baseline -AllowMissing)) 'Listing does not create the store.'
}
$first = Backup-ID (Run-Config $current @('-Action','Backup'))
Assert-Same $original
Assert ($original.Count -ge 65) "Unexpected number of installed settings: $($original.Count)."
$store = Get-WelaBackupDirectory -Baseline
Assert ($store -ne (Get-WelaBackupDirectory -Sacl -Create)) 'Separate backup storage.'
$captured = Read-WelaProtectedBackupFile $first before -Baseline
Assert ($captured.Kind -eq 'Snapshot' -and $captured.Items.Count -eq $original.Count) 'Manual snapshot includes all supported settings.'
foreach ($row in $captured.Items) { Assert ($row.Before -ceq $original[$row.Key]) "Backup data mismatch for $($row.Key)." }
Assert ((Run-Config $other @('-Action','ListBackups')).Contains("$first (Snapshot")) 'Other engine lists the protected snapshot.'
$collision = $false
try { Write-WelaProtectedBackupFile $first before @{} -Baseline } catch { $collision = $true }
Assert ($collision -and (Read-WelaProtectedBackupFile $first before -Baseline).Id -eq $first) 'Backups are immutable.'

# Policy editors can set a limit that is neither a whole EVTX chunk nor
# a chunk plus a header. Check the value returned by Windows before using it.
Invoke-WelaBaselineTool wevtutil.exe @('sl','Application','/ms:102400000')
$unusualSize = (Get-WinEvent -ListLog Application -ErrorAction Stop).MaximumSizeInBytes
Assert ($unusualSize -eq 102400000) 'Windows accepted the 100,000 KiB Application log setting.'
$customId = Backup-ID (Run-Config $other @('-Action','Backup','-Control','EventLogs'))
$custom = Read-WelaProtectedBackupFile $customId before -Baseline
Assert (($custom.Items | Where-Object Key -eq 'Size|Application').Before -ceq '102400000') 'Manual backup preserves the custom log limit.'

# Only the literal '*' value may change. A second value must survive even
# when the wildcard was absent at the time of the backup.
$reg = Get-FixtureKey
try {
    $reg.SetValue('WelaSibling','unchanged','String')
    $reg.DeleteValue('*',$false)
} finally { $reg.Dispose() }
$prior = Capture-Settings
$manual = Backup-ID (Run-Config $other @('-Action','Backup','-Control','Registry'))
$reg = Get-FixtureKey
try { $reg.SetValue('*','%SystemRoot%\WELA:Check','ExpandString') } finally { $reg.Dispose() }
$before = Capture-Settings
$run = Run-Config $current @('-Baseline','YamatoSecurity','-Auto')
$automatic = Backup-ID $run
Assert ($run -match 'Configure completed') 'All writes verified.'
$after = Capture-Settings
Assert ($after['Size|Application'] -ceq '134217728') 'Configuration resizes the non-aligned Application log.'
Assert ($after['Value|SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames|*'] -ceq 'String:*') 'Literal module wildcard was configured.'
$view = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry32')
try {
    $key = $view.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames')
    try { Assert ($key.GetValue('*') -ceq '*') 'The 32-bit view uses the same policy.' }
    finally { if ($key) { $key.Dispose() } }
} finally { $view.Dispose() }
Assert ((Run-Config $other @('-Auto')) -match 'No changes selected or needed') 'Second configuration is idempotent across engines.'
$automaticPlan = Read-WelaProtectedBackupFile $automatic before -Baseline
$receipt = Read-WelaProtectedBackupFile $automatic after -Baseline
Assert ($automaticPlan.Kind -eq 'Configure' -and $automaticPlan.Items.Count -eq $receipt.Started.Count) 'Complete receipt for the automatic backup.'
foreach ($row in $automaticPlan.Items) {
    Assert ($before[$row.Key] -ceq $row.Before -and $after[$row.Key] -ceq $row.After) "Recorded change for $($row.Key)."
}
$restore = @('-Action','Restore','-Backup',$automatic,'-Auto')
$receiptPath = Join-Path $store "$automatic.after"
[IO.File]::Move($receiptPath,"$receiptPath.hidden")
try {
    Assert ((Run-Config $other $restore 1) -match 'interactive review') 'An interrupted automatic restore cannot guess which writes occurred.'
    Assert ((Run-Config $other @('-Action','ListBackups')).Contains("$automatic (Configure, interrupted")) 'Interrupted backup is visible in the list.'
    Assert-Same $after
} finally { [IO.File]::Move("$receiptPath.hidden",$receiptPath) }
$path = Join-Path $store "$automatic.before"
$bytes = [IO.File]::ReadAllBytes($path)
try {
    $damaged = $bytes.Clone()
    $damaged[[int]($damaged.Length/2)] = $damaged[[int]($damaged.Length/2)] -bxor 1
    [IO.File]::WriteAllBytes($path,$damaged)
    $bad = Run-Config $other $restore 1
    Assert ($bad -notmatch 'Verified backup:') 'A corrupt backup cannot begin a restore.'
    Assert-Same $after
} finally { [IO.File]::WriteAllBytes($path,$bytes) }
$reg = Get-FixtureKey
try { $reg.SetValue('*','Later edit','String') } finally { $reg.Dispose() }
$edited = Capture-Settings
Assert ((Run-Config $other $restore 1) -match 'later change') 'A later administrator edit blocks the entire automatic restore.'
Assert-Same $edited
$reg = Get-FixtureKey
try { $reg.SetValue('*','*','String') } finally { $reg.Dispose() }
$partial = Run-Config $other ($restore + @('-Control','Registry'))
$undo = Backup-ID $partial
Assert ($partial -match 'Restore completed') 'Scoped restore from the other engine.'
$subset = Capture-Settings
foreach ($row in $automaticPlan.Items) {
    $expected = if ($row.Group -eq 'Registry') { $before[$row.Key] } else { $after[$row.Key] }
    Assert ($subset[$row.Key] -ceq $expected) "Selective restore for $($row.Key)."
}
$null = Run-Config $current @('-Action','Restore','-Backup',$undo,'-Auto')
Assert-Same $after
$null = Run-Config $other $restore
Assert-Same $before
Assert ((Get-WinEvent -ListLog Application).MaximumSizeInBytes -eq 102400000) 'Automatic backup restores the custom limit exactly.'
Assert ((Run-Config $current $restore) -match 'Nothing to restore') 'Repeated restore is a no-op.'
$null = Run-Config $current @('-Action','Restore','-Backup',$manual,'-Auto')
Assert-Same $prior
$reg = Get-FixtureKey
try {
    Assert ($reg.GetValueNames() -notcontains '*' -and $reg.GetValue('WelaSibling') -eq 'unchanged') 'Absent value and neighboring module preserved.'
    $reg.DeleteValue('WelaSibling')
} finally { $reg.Dispose() }
# A foreign registry type is left intact in the middle of an otherwise
# applicable group, including when restoring a partial backup.
$module = Get-WelaBaselineTargets Registry | Where-Object Name -eq 'EnableModuleLogging'
Set-WelaBaselineValue $module 'DWord:0'
$reg = Get-FixtureKey
try {
    $reg.SetValue('*',[string[]]@('Example','Other'),'MultiString')
    $testBackup = Run-Config $current @('-Action','Backup','-Control','Registry')
    $limited = Backup-ID $testBackup
    Assert ($testBackup -match 'Unsupported MultiString') 'Backup names the skipped registry type.'
    $partialData = Read-WelaProtectedBackupFile $limited before -Baseline
    Assert ($partialData.Omitted -eq 1 -and $partialData.Items.Key -notcontains 'Value|SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames|*') 'Snapshot excludes the unsupported value.'
    Assert ((Run-Config $other @('-Action','ListBackups')).Contains("$limited (Snapshot, 1 skipped")) 'ListBackups identifies the partial snapshot.'
    $partialRun = Run-Config $other @('-Control','Registry','-Auto')
    $rollback = Backup-ID $partialRun
    Assert ($partialRun -match 'Unsupported MultiString') 'An unsupported value does not block unrelated writes.'
    Assert ((Get-WelaBaselineValue $module) -ceq 'DWord:1') 'Supported settings are still applied.'
    Assert ($reg.GetValueKind('*') -eq 'MultiString' -and ($reg.GetValue('*') -join ',') -ceq 'Example,Other') 'Configuration preserves unrelated data and type.'
    $null = Run-Config $current @('-Action','Restore','-Backup',$rollback,'-Auto')
    Assert ((Get-WelaBaselineValue $module) -ceq 'DWord:0') 'Supported settings can still be restored.'
    Assert ($reg.GetValueKind('*') -eq 'MultiString' -and ($reg.GetValue('*') -join ',') -ceq 'Example,Other') 'Rollback leaves skipped data untouched.'
} finally {
    try { $reg.DeleteValue('*',$false) } finally { $reg.Dispose() }
}
$null = Run-Config $other @('-Action','Restore','-Backup',$first,'-Auto')
Assert-Same $original
Write-Host "PASS: $script:count native configure backup assertions. $($original.Count) settings checked, $($receipt.Started.Count) changed."
