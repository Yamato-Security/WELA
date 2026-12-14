# Only exercise the outgoing NTLM target on a disposable Windows runner.
param([switch]$AllowDisposableAuditWrite)
$ErrorActionPreference = 'Stop'
if (-not $AllowDisposableAuditWrite -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Explicit opt-in on a disposable GitHub-hosted Windows runner is required.'
}
. (Join-Path $PSScriptRoot '../WELA.ps1') help 6>$null
$outgoingTarget = @(Get-WelaBaselineTargets -Control Registry | Where-Object Name -eq 'RestrictSendingNTLMTraffic')
if ($outgoingTarget.Count -ne 1 -or $outgoingTarget[0].Desired -cne 'DWord:1') { throw 'Unexpected outgoing NTLM target.' }
# Scope the fixture to one value. Use the actual registry, prompts, DPAPI
# backups, preflight, plan and verification code from the command.
function Get-WelaBaselineTargets { $outgoingTarget[0] }
$messages = [Collections.Generic.List[string]]::new()
function Write-Host {
    param([Parameter(Position=0)]$Object,$ForegroundColor)
    $messages.Add([string]$Object)
}
$script:count = 0
function Assert($Value,$Message) {
    if (-not $Value) { throw "FAILED: $Message" }
    $script:count++
}
$original = Get-WelaBaselineValue $outgoingTarget[0]
try {
    foreach ($initial in 'Absent','DWord:0','DWord:2','DWord:1') {
        if ((Get-WelaBaselineValue $outgoingTarget[0]) -cne $initial) { Set-WelaBaselineValue $outgoingTarget[0] $initial }
        $messages.Clear()
        ConfigureAuditSettings -Control Registry -Auto
        $result = $messages -join [Environment]::NewLine
        if ($initial -in 'DWord:1','DWord:2') {
            Assert ((Get-WelaBaselineValue $outgoingTarget[0]) -ceq $initial) "Auto must keep $initial."
            Assert ($result -notmatch 'Verified backup:') "No write for $initial."
            continue
        }
        Assert ((Get-WelaBaselineValue $outgoingTarget[0]) -ceq 'DWord:1') "Audit all from $initial."
        if ($result -notmatch 'Verified backup: (WELA-CONFIG-\d{8}-\d{6}-[a-f0-9]{12})') { throw "No backup for $initial. $result" }
        $id = $Matches[1]
        $snapshot = Read-WelaProtectedBackupFile $id before -Baseline
        Assert ($snapshot.Items.Count -eq 1 -and $snapshot.Items[0].Before -ceq $initial -and $snapshot.Items[0].After -ceq 'DWord:1') 'The backup records the exact write.'
        ConfigureAuditSettings -Action Restore -Backup $id -Auto
        Assert ((Get-WelaBaselineValue $outgoingTarget[0]) -ceq $initial) "Restore $initial."
    }
} finally {
    if ((Get-WelaBaselineValue $outgoingTarget[0]) -cne $original) { Set-WelaBaselineValue $outgoingTarget[0] $original }
}
Assert ((Get-WelaBaselineValue $outgoingTarget[0]) -ceq $original) 'Original value restored.'
Write-Output "PASS: $script:count native outgoing NTLM assertions."
