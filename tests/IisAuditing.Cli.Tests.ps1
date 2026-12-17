# Public command-line guards for configure-iis. Every case exits before reading or changing the host.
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

$r = Wela @('configure-iis', '-Help')
Assert ($r.ExitCode -eq 0 -and $r.Output -match 'Usage: \./WELA\.ps1 configure-iis' -and $r.Output -match 'never installs') 'Help describes the command and exits 0.'
Assert ($r.Output -match '-Backup' -and $r.Output -match 'ListBackups' -and $r.Output -match 'stops IIS') 'Help explains named rollback and downtime.'
Assert ($r.Output -match 'default: AuditPolicy,Sacl,W3cLogging,DfirLogging' -and $r.Output -match 'X-Forwarded-For' -and $r.Output -match 'IIS-Configuration event log') 'Help lists DfirLogging as a default group and what it changes.'
$r = Wela @('audit-iis', '-Help')
Assert ($r.ExitCode -eq 0 -and $r.Output -match 'Read-only' -and $r.Output -notmatch '-Action') 'Audit has no configuration modes.'
Assert ($r.Output -match 'Central W3C.*s-sitename.*SiteName') 'Help identifies the extra site field for central W3C logging.'
Assert ($r.Output -match 'recommended for investigations' -and $r.Output -match 'X-Forwarded-For') 'Audit help mentions the separate DFIR section.'
$r = Wela @('help')
foreach ($cmd in 'audit-iis','audit-sacl','configure-iis','configure-sacl') {
    Assert ($r.Output -match "WELA.ps1 $cmd") "The command list includes $cmd."
}
$r = Wela @('configure-sacl', '-Help')
Assert ($r.Output -match 'ListBackups' -and $r.Output -match 'Restore -Backup' -and $r.Output -match 'MigrateServiceAuditing') 'SACL help includes rollback and migration.'
$r = Wela @('audit-sacl', '-Help')
Assert ($r.Output -match 'Read-only' -and $r.Output -match 'csv' -and $r.Output -notmatch '-Action') 'Read-only SACL help includes CSV output.'
foreach ($cmd in 'audit-iis','audit-sacl') {
    foreach ($params in @(
        @('-Auto'), @('-Action','Configure'), @('-Action','Restore','-Backup','WELA-20261213-000000-111111111111'),
        @('-Action','ListBackups'), @('-Control','Sacl'), @('-IncludeNoisy'), @('-MigrateServiceAuditing'),
        @('-IisAuditAction','Configure'), @('-WhatIf')
    )) {
        $r = Wela (@($cmd) + $params)
        Assert ($r.ExitCode -eq 1 -and $r.Output -notmatch 'Checking the logging|Object access rules|requires Administrator|can only run on Windows') "$cmd $params rejected before host access."
    }
}
foreach ($case in @(
    @{ Args = @('configure-iis', '-Action', 'Plan'); Pattern = "Invalid -Action 'Plan'" },
    @{ Args = @('configure-iis', '-Action', 'Restore'); Pattern = 'Restore requires' },
    @{ Args = @('configure-iis', '-Action', 'Restore', '-Auto'); Pattern = 'Restore requires' },
    @{ Args = @('configure-iis', '-Action', 'Restore', '-Backup', '..\WELA-20261213-010000-abcdef012345'); Pattern = 'Restore requires' },
    @{ Args = @('configure-iis', '-Action', 'Restore', '-Backup', 'WELA-20261213-010000-abcdef012345.before'); Pattern = 'Restore requires' },
    @{ Args = @('configure-iis', '-Action', 'Restore', '-Backup', 'WELA-20261213-010000-abcdef012345', '-WhatIf'); Pattern = 'Unexpected arguments' },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Backup', 'WELA-20261213-010000-abcdef012345'); Pattern = 'only used with Restore' },
    @{ Args = @('configure-iis', '-Action', 'ListBackups', '-Auto'); Pattern = 'only used with Configure or Restore' },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Control', 'Bogus'); Pattern = "Invalid -Control 'Bogus'" },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Control', 'AuditPolicy,Bogus'); Pattern = "Invalid -Control 'Bogus'" },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Control', ','); Pattern = 'non-empty control names' },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Control', 'Sacl, '); Pattern = 'non-empty control names' },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Contro1', 'W3cLogging'); Pattern = 'Unexpected arguments' },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-WhatIf'); Pattern = 'Unexpected arguments' },
    @{ Args = @('configure-iis', '-Action', 'Configure', 'W3cLogging'); Pattern = 'Unexpected arguments' },
    @{ Args = @('configure-iis', '-Action', 'Audit', '-Auto'); Pattern = 'Invalid -Action' },
    @{ Args = @('configure-iis', '-IncludeNoisy'); Pattern = 'apply only' },
    @{ Args = @('configure-iis', '-Action', 'Restore', '-Backup', 'WELA-SACL-20261213-010000-abcdef012345'); Pattern = 'Restore requires' },
    @{ Args = @('configure-sacl', '-Action', 'Restore', '-Backup', 'WELA-20261213-010000-abcdef012345'); Pattern = 'Restore requires' },
    @{ Args = @('configure-sacl', '-Action', 'Restore', '-Backup', '../WELA-SACL-20261213-010000-abcdef012345'); Pattern = 'Restore requires' },
    @{ Args = @('configure-sacl', '-Action', 'Restore', '-Auto'); Pattern = 'Restore requires' },
    @{ Args = @('configure-sacl', '-Action', 'ListBackups', '-MigrateServiceAuditing'); Pattern = 'apply only' },
    @{ Args = @('configure-sacl', '-Control', 'AuditPolicy', '-IncludeNoisy'); Pattern = 'apply only' },
    @{ Args = @('configure-sacl', '-Control', 'W3cLogging'); Pattern = 'Invalid -Control' },
    @{ Args = @('configure-sacl', '-Control', 'DfirLogging'); Pattern = 'Invalid -Control' },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Control', 'DfirLogging,Bogus'); Pattern = "Invalid -Control 'Bogus'" },
    @{ Args = @('configure-iis', '-Action', 'Configure', '-Control', 'dfir'); Pattern = "Invalid -Control 'dfir'" },
    @{ Args = @('audit-iis', '-Control', 'DfirLogging'); Pattern = 'configuration option' },
    @{ Args = @('configure-sacl', '-Action', 'Restore', '-Backup', 'WELA-SACL-20261213-010000-abcdef012345', '-IncludeNoisy'); Pattern = 'apply only' },
    @{ Args = @('configure-sacl', '-WhatIf'); Pattern = 'Unexpected arguments' },
    @{ Args = @('iis-auditing'); Pattern = 'audit-iis' },
    @{ Args = @('sacl-auditing'); Pattern = 'audit-sacl' }
)) {
    $r = Wela $case.Args
    Assert ($r.ExitCode -eq 1 -and $r.Output -match [regex]::Escape($case.Pattern) -and $r.Output -notmatch 'Checking the logging') "$($case.Args -join ' ') is rejected before any read: $($r.Output)"
}
# -File can drop empty arguments in Windows PowerShell. Exercise PowerShell's
# parameter binding directly, without passing -Auto to a real host.
foreach ($empty in @("''", '@()', '$null')) {
    $cmd = "& '$($wela.Replace("'", "''"))' configure-iis -Action Configure -Control $empty"
    $output = (& $engine -NoLogo -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String)
    Assert ($LASTEXITCODE -eq 1 -and $output -match 'non-empty control names' -and $output -notmatch 'Checking the logging') "Explicit empty control $empty is rejected before any read: $output"
}
if (($null -ne $IsWindows) -and -not $IsWindows) {
    $r = Wela @('configure-iis')
    Assert ($r.ExitCode -eq 1 -and $r.Output -match 'can only run on Windows') 'Other platforms are refused.'
    $r = Wela @('configure-iis', '-Control', 'DfirLogging', '-Auto')
    Assert ($r.ExitCode -eq 1 -and $r.Output -match 'can only run on Windows' -and $r.Output -notmatch 'Invalid -Control') 'DfirLogging is accepted as a control.'
}

Write-Host "PASS: $script:assertions IIS and SACL CLI assertions."
exit 0
