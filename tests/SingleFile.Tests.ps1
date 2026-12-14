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
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"PASS: $script:assertions single-file assertions."
