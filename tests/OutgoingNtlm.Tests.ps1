# Exercise the real planner, preflight, backup and restore with in-memory I/O.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../WELA.ps1') help 6>$null
$script:count = 0
function Assert($Value,[string]$Message) {
    if (-not $Value) { throw "FAILED: $Message" }
    $script:count++
}
function Reset-Policy($Value) {
    $script:state = @{
        Current=$Value; Reads=0; Writes=0; Prompt=''; Answer=''; ChangeOnRead=0
        ChangeInPrompt=$false; Fault=''; Backups=@{}; Last=$null; Incoming='DWord:2'
        Messages=[Collections.Generic.List[string]]::new()
    }
}
# Assert the complete host messages before Windows PowerShell formats
# the long remediation command for the current console width.
function Write-Host {
    param([Parameter(Position=0)]$Object,$ForegroundColor)
    $state.Messages.Add([string]$Object)
}
function Test-Path { return $false }
function Get-WelaDomainNtlmState { @{ Applicable=$false; Description='Not a domain controller' } }
function Read-WelaBaselineRegistry($Target) {
    if ($Target.Name -eq 'AuditReceivingNTLMTraffic') { return $state.Incoming }
    if ($Target.Name -ne 'RestrictSendingNTLMTraffic') { return $Target.Desired }
    $state.Reads++
    if ($state.Reads -eq $state.ChangeOnRead) { $state.Current='DWord:2' }
    if ($state.Fault -eq 'Read') { throw 'Unreadable policy.' }
    return $state.Current
}
function Write-WelaBaselineRegistryValue($Target,$Value) {
    if ($Target.Name -eq 'AuditReceivingNTLMTraffic') { $state.Incoming=$Value; return }
    if ($Target.Name -ne 'RestrictSendingNTLMTraffic') { throw "Unexpected write to $($Target.Name)" }
    $snapshot = $state.Backups["$($state.Last).before"]
    $entry = @($snapshot.Items | Where-Object Key -eq $Target.Key)
    if ($entry.Count -ne 1 -or $entry[0].Before -cne $state.Current -or $entry[0].After -cne $Value) {
        throw 'Missing or incorrect pre-write backup.'
    }
    $state.Writes++
    if ($state.Fault -eq 'Write') { throw 'Access denied.' }
    if ($state.Fault -ne 'Ignore') { $state.Current = $Value }
}
function Write-WelaProtectedBackupFile($Id,$Stage,$Data,[switch]$Baseline) {
    if (-not $Baseline) { throw 'Incorrect backup namespace.' }
    $state.Backups["$Id.$Stage"] = $Data
    $state.Last = $Id
}
function Read-WelaProtectedBackupFile($Id,$Stage,[switch]$Baseline) { $state.Backups["$Id.$Stage"] }
function Read-Host($Prompt) {
    $state.Prompt = $Prompt
    if ($state.ChangeInPrompt) { $state.Current='DWord:2' }
    return $state.Answer
}
function Expect-Failure([string]$Pattern,[switch]$Interactive) {
    try { ConfigureAuditSettings -Control Registry -Auto:(-not $Interactive) 6>$null }
    catch { Assert ($_.Exception.Message -match $Pattern) "Unexpected error: $_"; return }
    throw "Expected failure matching $Pattern."
}

foreach ($initial in 'Absent','DWord:0') {
    Reset-Policy $initial
    $state.Incoming='Absent'
    ConfigureAuditSettings -Control Registry -Auto 6>$null
    Assert ($state.Writes -eq 1 -and $state.Current -ceq 'DWord:1' -and -not $state.Prompt) "Audit from $initial with no prompt."
    Assert ($state.Incoming -ceq 'DWord:2') 'The incoming policy still audits all accounts.'
    $automaticId = $state.Last
    ConfigureAuditSettings -Control Registry -Auto 6>$null
    Assert ($state.Last -eq $automaticId -and $state.Writes -eq 1) 'No second write or backup.'
    ConfigureAuditSettings -Action Restore -Backup $automaticId -Auto 6>$null
    Assert ($state.Current -ceq $initial -and $state.Incoming -ceq 'Absent') 'Restore exact initial state.'
    Reset-Policy $initial
    ConfigureAuditSettings -Control Registry 6>$null
    Assert ($state.Prompt -match '\(Y/n\)' -and $state.Current -ceq 'DWord:1') 'Enter accepts auditing when no deny is present.'
    Reset-Policy $initial
    $state.Answer='n'
    ConfigureAuditSettings -Control Registry 6>$null
    Assert (-not $state.Writes -and -not $state.Last) 'A declined change creates no backup.'

    Reset-Policy $initial
    $state.ChangeInPrompt=$true
    Expect-Failure 'Unexpected Before' -Interactive
    Assert (-not $state.Writes -and -not $state.Last -and $state.Current -ceq 'DWord:2') 'A new deny during confirmation is preserved.'
    foreach ($read in 2,3) {
        Reset-Policy $initial
        $state.ChangeOnRead=$read
        Expect-Failure 'Unexpected Before'
        Assert (-not $state.Writes -and $state.Current -ceq 'DWord:2') "Auto respects a deny at read $read."
    }
}
foreach ($unchanged in 'DWord:1','DWord:2','DWord:3','QWord:0','String:0','String:2','ExpandString:0') {
    Reset-Policy $unchanged
    ConfigureAuditSettings -Control Registry -Auto
    Assert (-not $state.Prompt -and -not $state.Writes -and -not $state.Last -and $state.Current -ceq $unchanged) "Auto preserves $unchanged."
    if ($unchanged -ceq 'DWord:2') {
        $message = $state.Messages -join [Environment]::NewLine
        Assert ($message -match 'Deny all was kept' -and $message -match 'Set-ItemProperty.+RestrictSendingNTLMTraffic -Value 1') "Warn and give the manual correction. Output: $message"
    }
}
foreach ($answer in '','n','N','yes','y','Y') {
    Reset-Policy 'DWord:2'
    $state.Answer = $answer
    ConfigureAuditSettings -Control Registry 6>$null
    Assert ($state.Prompt -match '\(y/N\)') 'Deny replacement defaults to No.'
    if ($answer -eq 'y') {
        Assert ($state.Current -ceq 'DWord:1' -and $state.Writes -eq 1) 'Explicit approval audits instead of denying.'
        ConfigureAuditSettings -Action Restore -Backup $state.Last -Auto 6>$null
        Assert ($state.Current -ceq 'DWord:2') 'Rollback can reinstate an intentional deny.'
    } else {
        Assert ($state.Current -ceq 'DWord:2' -and -not $state.Writes -and -not $state.Last) "Answer '$answer' preserves Deny all."
    }
}
foreach ($case in @{Type='Read'; Error='Configure incomplete'},@{Type='Write';Error='Access denied'},@{Type='Ignore';Error='Unexpected After'}) {
    Reset-Policy 'DWord:0'
    $state.Fault = $case.Type
    Expect-Failure $case.Error
    Assert ($state.Current -ceq 'DWord:0') "A $($case.Type) failure cannot be reported as success."
}
Write-Output "PASS: $script:count outgoing NTLM assertions (mocked registry)."
