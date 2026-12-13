# Public command-line guards for iis-auditing. Every case exits before reading or changing the host.
$ErrorActionPreference = 'Stop'
$wela = Join-Path $PSScriptRoot '../WELA.ps1'
$engine = (Get-Process -Id $PID).Path
$script:assertions = 0
function Assert($Value, [string]$Message) { if (-not $Value) { throw "FAILED: $Message" }; $script:assertions++ }
function Wela([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $output = (@(& $engine -NoLogo -NoProfile -NonInteractive -File $wela @Arguments 2>&1) | ForEach-Object { "$_" }) -join "`n"
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
}

$r = Wela @('iis-auditing', '-Help')
Assert ($r.ExitCode -eq 0 -and $r.Output -match 'Usage: \./WELA\.ps1 iis-auditing' -and $r.Output -match 'never installs') 'Help describes the command and exits 0.'
Assert ($r.Output -match 'IisAuditBackup' -and $r.Output -match 'ListBackups' -and $r.Output -match 'stops IIS') 'Help explains named rollback and downtime.'
Assert ($r.Output -match 'Central W3C.*s-sitename.*SiteName') 'Help identifies the extra site field for central W3C logging.'
$r = Wela @('help')
Assert ($r.Output -match 'iis-auditing -IisAuditAction Configure') 'The command list includes iis-auditing.'
foreach ($case in @(
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Plan'); Pattern = "Invalid -IisAuditAction 'Plan'" },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Restore'); Pattern = 'Restore requires' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Restore', '-Auto'); Pattern = 'Restore requires' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Restore', '-IisAuditBackup', '..\WELA-20261213-010000-abcdef012345'); Pattern = 'Restore requires' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Restore', '-IisAuditBackup', 'WELA-20261213-010000-abcdef012345.before'); Pattern = 'Restore requires' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Restore', '-IisAuditBackup', 'WELA-20261213-010000-abcdef012345', '-WhatIf'); Pattern = 'Unexpected arguments' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', '-IisAuditBackup', 'WELA-20261213-010000-abcdef012345'); Pattern = 'only used with Restore' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'ListBackups', '-Auto'); Pattern = 'only used with Configure or Restore' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', '-IisAuditControl', 'Bogus'); Pattern = "Invalid -IisAuditControl 'Bogus'" },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', '-IisAuditControl', 'AuditPolicy,Bogus'); Pattern = "Invalid -IisAuditControl 'Bogus'" },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', '-IisAuditControl', ','); Pattern = 'non-empty control names' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', '-IisAuditControl', 'Sacl, '); Pattern = 'non-empty control names' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', '-IisAuditContro1', 'W3cLogging'); Pattern = 'Unexpected arguments' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', '-WhatIf'); Pattern = 'Unexpected arguments' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Configure', 'W3cLogging'); Pattern = 'Unexpected arguments' },
    @{ Args = @('iis-auditing', '-IisAuditControl', 'Sacl'); Pattern = 'only used with' },
    @{ Args = @('iis-auditing', '-IisAuditAction', 'Audit', '-Auto'); Pattern = 'only used with' }
)) {
    $r = Wela $case.Args
    Assert ($r.ExitCode -eq 1 -and $r.Output -match [regex]::Escape($case.Pattern) -and $r.Output -notmatch 'Checking the logging') "$($case.Args -join ' ') is rejected before any read: $($r.Output)"
}
# -File can drop empty arguments in Windows PowerShell. Exercise PowerShell's
# parameter binding directly, without passing -Auto to a real host.
foreach ($empty in @("''", '@()', '$null')) {
    $cmd = "& '$($wela.Replace("'", "''"))' iis-auditing -IisAuditAction Configure -IisAuditControl $empty"
    $output = (& $engine -NoLogo -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String)
    Assert ($LASTEXITCODE -eq 1 -and $output -match 'non-empty control names' -and $output -notmatch 'Checking the logging') "Explicit empty control $empty is rejected before any read: $output"
}
if (($null -ne $IsWindows) -and -not $IsWindows) {
    $r = Wela @('iis-auditing')
    Assert ($r.ExitCode -eq 1 -and $r.Output -match 'can only run on Windows') 'Other platforms are refused.'
}

Write-Host "PASS: $script:assertions IIS auditing CLI assertions."
exit 0
