# Public syntax only. These cases must fail before they can read or change host settings.
$ErrorActionPreference = 'Stop'
$wela = Join-Path $PSScriptRoot '../WELA.ps1'
$engine = (Get-Process -Id $PID).Path
$count = 0
function Check([string[]]$Options, [string]$Expected, [int]$ExitCode=1) {
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $text = & $engine -NoLogo -NoProfile -NonInteractive -File $wela @Options 2>&1 | Out-String
    if ($LASTEXITCODE -ne $ExitCode -or $text -notmatch $Expected) { throw "Unexpected exit $LASTEXITCODE for $Options. $text" }
    $script:count++
}
Check @('configure','-Help') '(?s)-Action Backup.*ListBackups.*Restore -Backup.*EventLogs,Registry,AuditPolicy,ADCS' 0
Check @('help') '(?s)configure +-Action Backup.*configure +-Action Restore' 0
Check @('configure','Backup') 'Unexpected arguments'
Check @('configure','-Action','Unknown') 'Invalid -Action'
Check @('configure','-Baseline','ASD','-Auto') 'Only -Baseline YamatoSecurity'
Check @('configure','-Action','Backup','-IncludeNoisy') 'apply only'
Check @('configure','-Action','Backup','-Control','Sacl') 'Invalid -Control'
Check @('configure','-Action','Backup','-Auto') 'Omit -Auto'
Check @('configure','-Action','ListBackups','-Control','EventLogs') 'does not accept'
Check @('configure','-Control','Registry,,EventLogs','-Auto') 'Invalid -Control'
Check @('configure','-Backup','x') 'only used with Restore'
Check @('configure','-Action','Restore','-Auto') 'Restore requires'
Check @('configure','-Action','Restore','-Backup','WELA-SACL-20261213-010000-abcdef012345') 'Restore requires'
Check @('configure','-Action','Restore','-Backup','WELA-20261213-010000-abcdef012345') 'Restore requires'
Check @('configure','-Action','Restore','-Backup','..\WELA-CONFIG-20261213-010000-abcdef012345') 'Restore requires'
Check @('configure-sacl','-Action','Restore','-Backup','WELA-CONFIG-20261213-010000-abcdef012345') 'Restore requires'
Check @('configure-iis','-Action','Backup') 'Invalid -Action'
Check @('configure','-WhatIf') 'Unexpected arguments'
Check @('configure','-Auto','-WhatIf') 'Unexpected arguments'
Check @('configure','-WhatIf','-Auto') 'Unexpected arguments'
Check @('configure','-Debug') 'Unexpected arguments'
$global:LASTEXITCODE = 0
Write-Host "PASS: $count configure CLI assertions."
