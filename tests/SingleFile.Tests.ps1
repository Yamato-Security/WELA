# Compare a single-file WELA.ps1 (tools/build_single_file.py) with the zip layout
# (WELA.ps1 plus config/). Only temporary directories are written. On Windows,
# audit-settings runs in both layouts and its CSV reports must match.
param([string]$SingleFile)
$ErrorActionPreference = 'Stop'
$script:assertions = 0
function Assert($Value, [string]$Message) { if (-not $Value) { throw "FAILED: $Message" }; $script:assertions++ }

$repo = Split-Path -Parent $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) "wela-single-file-$([guid]::NewGuid().ToString('N'))"
$single = Join-Path $work 'single'
$zip = Join-Path $work 'zip'
New-Item -ItemType Directory -Path $single, $zip | Out-Null
# Run the child processes in the edition under test (Windows PowerShell 5.1 or PowerShell 7).
$shell = (Get-Process -Id $PID).Path
try {
    if ($SingleFile) { Copy-Item -LiteralPath $SingleFile -Destination (Join-Path $single 'WELA.ps1') }
    else {
        $python = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
        & $python (Join-Path $repo 'tools/build_single_file.py') --output (Join-Path $single 'WELA.ps1')
        Assert ($LASTEXITCODE -eq 0) 'The single-file build succeeds.'
    }
    Copy-Item -LiteralPath (Join-Path $repo 'WELA.ps1') -Destination $zip
    Copy-Item -LiteralPath (Join-Path $repo 'config') -Destination $zip -Recurse
    $head = [IO.File]::ReadAllBytes((Join-Path $single 'WELA.ps1'))[0..2] -join ','
    Assert ($head -eq '239,187,191') 'The single file starts with a UTF-8 BOM for Windows PowerShell 5.1.'

    # Parse each config the way WELA does and print short digests.
    $dump = Join-Path $work 'dump.ps1'
    Set-Content -LiteralPath $dump -Encoding UTF8 -Value @'
param([string]$Dir)
$ErrorActionPreference = 'Stop'
. (Join-Path $Dir 'WELA.ps1') help 6>$null | Out-Null
function Get-Digest([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-', '')
}
"Embedded=$($WelaEmbeddedConfig.Count)"
"Baselines=$(Get-Digest (GetBaselineConfig | ConvertTo-Json -Depth 30 -Compress))"
"Rules=$(Get-Digest (Get-WelaConfigText $SecurityRulesPath | ConvertFrom-Json | ConvertTo-Json -Depth 30 -Compress))"
"Targets=$(Get-Digest (Read-WelaSaclCatalog | ConvertTo-Json -Depth 30 -Compress))"
$map = @(Get-WelaConfigText $SaclRulesPath | ConvertFrom-Csv)
"Map=$(Get-Digest ($map | ConvertTo-Json -Depth 5 -Compress))"
"Rows=$($map.Count)"
$file = Join-Path $Dir 'config/audit_sacl_rules.csv'
if (Test-Path -LiteralPath $file) { "ImportCsv=$(Get-Digest (@(Import-Csv -LiteralPath $file -Encoding UTF8) | ConvertTo-Json -Depth 5 -Compress))" }
'@
    function Invoke-Dump([string]$Dir) {
        $lines = @(& $shell -NoProfile -ExecutionPolicy Bypass -File $dump -Dir $Dir 2>&1 | ForEach-Object { "$_" })
        Assert ($LASTEXITCODE -eq 0) "Config dump succeeds in $Dir. $($lines -join ' ')"
        $values = @{}
        foreach ($line in $lines) { if ($line -match '^(\w+)=(.*)$') { $values[$Matches[1]] = $Matches[2] } }
        return $values
    }
    $a = Invoke-Dump $single
    $b = Invoke-Dump $zip
    Assert ($a.Embedded -eq '4') 'The single file carries four config files.'
    Assert ($b.Embedded -eq '0') 'The repository script carries no config.'
    foreach ($key in 'Baselines', 'Rules', 'Targets', 'Map') {
        Assert ($a[$key] -and $a[$key] -ceq $b[$key]) "$key parse identically from the built-in copy and from config/."
    }
    Assert ($b.Map -ceq $b.ImportCsv) 'ConvertFrom-Csv on the text matches Import-Csv on the file.'
    Assert ([int]$a.Rows -gt 0 -and $a.Rows -eq $b.Rows) 'Both layouts read every SACL rule row.'

    # A config file beside the single file takes precedence, with a notice.
    $override = Join-Path $single 'config'
    New-Item -ItemType Directory -Path $override | Out-Null
    Set-Content -LiteralPath (Join-Path $override 'security_rules.json') -Encoding UTF8 -Value '[{"title":"override"}]'
    $probe = Join-Path $work 'probe.ps1'
    Set-Content -LiteralPath $probe -Encoding UTF8 -Value @'
param([string]$Dir)
$ErrorActionPreference = 'Stop'
. (Join-Path $Dir 'WELA.ps1') help 6>$null | Out-Null
"Title=$((Get-WelaConfigText $SecurityRulesPath | ConvertFrom-Json)[0].title)"
$null = Get-WelaConfigText $SecurityRulesPath
"Baselines=$(@((GetBaselineConfig).baselines.PSObject.Properties).Count)"
'@
    $output = @(& $shell -NoProfile -ExecutionPolicy Bypass -File $probe -Dir $single 6>&1 2>&1 | ForEach-Object { "$_" })
    Assert ($output -contains 'Title=override') "config/security_rules.json overrides the built-in rules. $($output -join ' ')"
    Assert (@($output | Where-Object { $_ -like '`[INFO`] Using *security_rules.json instead of the copy built into WELA.ps1.' }).Count -eq 1) 'The override is reported once.'
    Assert (@($output | Where-Object { $_ -match '^Baselines=[1-9]' }).Count -eq 1) 'Other configs still come from the built-in copy.'
    Remove-Item -LiteralPath $override -Recurse -Force

    if ($env:OS -eq 'Windows_NT') {
        foreach ($dir in $single, $zip) {
            Push-Location $dir
            try {
                $log = @(& $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dir 'WELA.ps1') audit-settings -Baseline YamatoSecurity 2>&1 | ForEach-Object { "$_" })
                Assert ($LASTEXITCODE -eq 0) "audit-settings succeeds in $dir. $($log | Select-Object -Last 5)"
            } finally { Pop-Location }
        }
        foreach ($name in 'WELA-Audit-Result.csv', 'UsableRules.csv', 'UnusableRules.csv') {
            $left = Join-Path $single $name
            $right = Join-Path $zip $name
            Assert ((Test-Path -LiteralPath $left) -and (Test-Path -LiteralPath $right)) "Both layouts write $name."
            Assert ((Get-FileHash -LiteralPath $left).Hash -eq (Get-FileHash -LiteralPath $right).Hash) "$name is identical in both layouts."
        }
        Assert (@(Import-Csv -LiteralPath (Join-Path $single 'UsableRules.csv')).Count -gt 0) 'The single file finds usable rules.'
    }

    # Exercise the real command dispatch in a child, including its process exit status.
    function Invoke-TestCommand([string[]]$Arguments, [int]$ExpectedExit) {
        $ErrorActionPreference = 'Continue'
        $PSNativeCommandUseErrorActionPreference = $false
        $text = & $shell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File @Arguments 2>&1 | Out-String
        Assert ($LASTEXITCODE -eq $ExpectedExit) "Expected exit $ExpectedExit for $Arguments, got $LASTEXITCODE. $text"
        return $text
    }

    # Callers that stop on errors must not continue with stale reports.
    $caller = Join-Path $work 'caller.ps1'
    Set-Content -LiteralPath $caller -Encoding UTF8 -Value @'
param([string]$Wela)
$ErrorActionPreference = 'Stop'
& $Wela audit-settings -Baseline YamatoSecurity -Debug
'Consuming audit reports'
'@
    # An unreadable override must fail the audit, even with a valid embedded copy.
    foreach ($dir in $single, $zip) {
        $rules = Join-Path $dir 'config/security_rules.json'
        if ($dir -eq $single) {
            [void][IO.Directory]::CreateDirectory($override)
            [IO.File]::Copy((Join-Path $zip 'config/security_rules.json'), $rules)
        }
        [IO.File]::WriteAllText((Join-Path $dir 'auditpol.txt'), 'PC,Policy,System,{0CCE9215-69AE-11D9-BED3-505054503030},Success,,1')
        $report = Join-Path $dir 'UsableRules.csv'
        [IO.File]::WriteAllText($report, 'previous run')
        $lock = [IO.File]::Open($rules, 'Open', 'Read', 'None')
        try {
            $text = Invoke-TestCommand @((Join-Path $dir 'WELA.ps1'), 'audit-settings', '-Baseline', 'YamatoSecurity', '-Debug') 1
            Assert ($text -match 'security_rules\.json' -and $text -notmatch 'Audit check result saved') 'The error identifies the unreadable rules file.'
            $text = Invoke-TestCommand @($caller, (Join-Path $dir 'WELA.ps1')) 1
            Assert ($text -notmatch 'Consuming audit reports') 'The calling script stops before reading stale reports.'
            Assert ([IO.File]::ReadAllText($report) -eq 'previous run') 'A failed audit leaves the previous report untouched.'
        } finally { $lock.Dispose() }
    }

    # If the first CSV cannot be written, the other reports must stay untouched.
    $blockedReport = Join-Path $single 'WELA-Audit-Result.csv'
    [IO.File]::Delete($blockedReport)
    [void][IO.Directory]::CreateDirectory($blockedReport)
    $text = Invoke-TestCommand @((Join-Path $single 'WELA.ps1'), 'audit-settings', '-Baseline', 'YamatoSecurity', '-Debug') 1
    Assert ($text -notmatch 'Audit check result saved') 'A blocked export must not report success.'
    Assert ([IO.File]::ReadAllText((Join-Path $single 'UsableRules.csv')) -eq 'previous run') 'The next CSV was not overwritten.'

    # Brackets are literal directory characters. Stub downloads locally, including
    # an interrupted final request after the other three files have downloaded.
    $install = Join-Path $work 'WELA [522]'
    [void][IO.Directory]::CreateDirectory($install)
    $scriptPath = Join-Path $install 'WELA.ps1'
    [IO.File]::Copy((Join-Path $single 'WELA.ps1'), $scriptPath)
    $update = Join-Path $work 'update.ps1'
    Set-Content -LiteralPath $update -Encoding UTF8 -Value @'
param([string]$Wela, [string]$Mode, [string]$Fixtures)
function Invoke-WebRequest {
    [CmdletBinding()]
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    $name = $Uri.Split('/')[-1]
    if ($name -eq 'audit_sacl_rules.csv' -and $Mode -eq 'interrupt') {
        [IO.File]::WriteAllText($OutFile, 'incomplete')
        throw 'simulated interrupted download'
    }
    if ($name -eq 'security_rules.json' -and $Mode -eq 'empty') {
        [IO.File]::WriteAllText($OutFile, '')
        return
    }
    [IO.File]::Copy((Join-Path $Fixtures $name), $OutFile)
}
& $Wela update-rules
'@
    $config = Join-Path $install 'config'
    $fixtures = Join-Path $repo 'config'
    $names = 'security_rules.json', 'audit_sacl_targets.json', 'audit_sacl_rules.csv', 'eid_subcategory_mapping.csv'
    $null = Invoke-TestCommand @($update, $scriptPath, 'ok', $fixtures) 0
    foreach ($name in $names) {
        $saved = Get-FileHash -LiteralPath (Join-Path $config $name)
        Assert ($saved.Hash -eq (Get-FileHash -LiteralPath (Join-Path $fixtures $name)).Hash) "Installed $name under a bracketed path."
    }
    $existing = Join-Path $config 'security_rules.json'
    [IO.File]::WriteAllText($existing, '[{"title":"old"}]')
    foreach ($mode in 'interrupt', 'empty') {
        $text = Invoke-TestCommand @($update, $scriptPath, $mode, $fixtures) 1
        $failedName = if ($mode -eq 'empty') { 'security_rules.json' } else { 'audit_sacl_rules.csv' }
        Assert ($text.Contains($failedName) -and $text -notmatch 'Saved to ') "A failed download ($mode) reports the file and publishes nothing."
        Assert ([IO.File]::ReadAllText($existing) -eq '[{"title":"old"}]') 'A failed download preserves the previous configuration.'
        Assert (@(Get-ChildItem -LiteralPath $config -Force).Count -eq $names.Count) 'No staging files remain.'
    }
    $null = Invoke-TestCommand @($update, $scriptPath, 'ok', $fixtures) 0
    Assert ((Get-FileHash -LiteralPath $existing).Hash -eq (Get-FileHash -LiteralPath (Join-Path $fixtures 'security_rules.json')).Hash) 'A retry updates an existing file.'
    # A directory cannot be replaced by a config file. Do not claim success.
    $blocked = Join-Path $config 'audit_sacl_targets.json'
    [IO.File]::Delete($blocked)
    [void][IO.Directory]::CreateDirectory($blocked)
    $text = Invoke-TestCommand @($update, $scriptPath, 'ok', $fixtures) 1
    Assert ($text.Contains('audit_sacl_targets.json') -and $text -notmatch 'Saved to ') 'A blocked destination fails the update.'
    Assert (@(Get-ChildItem -LiteralPath $config -Force).Count -eq $names.Count) 'Destination errors leave no staging files.'
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"PASS: $script:assertions single-file assertions."
# GitHub Actions otherwise returns the last child process's expected failure.
exit 0
