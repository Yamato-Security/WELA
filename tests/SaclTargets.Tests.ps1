# Portable checks for config/audit_sacl_targets.json, the target list that configure-sacl applies.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '../config/audit_sacl_targets.json'
$targets = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
$script:assertions = 0
function Assert($Value, [string]$Message) { if (-not $Value) { throw "FAILED: $Message" }; $script:assertions++ }
# Exact enum member names. (A PowerShell cast also accepts unique prefixes such as 'SetValu'.)
function Test-EnumName([type]$Type, [string]$Name) { return [Enum]::GetNames($Type) -ccontains $Name }

$registrySections = @('registry', 'registry_existing')
$userSections = @('user_registry', 'user_registry_existing')
foreach ($section in $registrySections + $userSections + @('files', 'user_files')) {
    Assert ($null -ne $targets.$section -and @($targets.$section).Count -gt 0) "Section $section exists and is not empty."
}

foreach ($section in $registrySections + $userSections) {
    $seen = @{}
    foreach ($t in $targets.$section) {
        $name = if ($t.PSObject.Properties['path']) { $t.path } else { $t.key }
        Assert ($name) "$section entries name a key."
        Assert (-not $seen.ContainsKey($name.ToLowerInvariant())) "$section lists $name once."
        $seen[$name.ToLowerInvariant()] = $true
        Assert ($t.note) "$name explains which rule it serves."
        Assert ($t.inherit -is [bool]) "$name has a boolean inherit flag."
        foreach ($right in @($t.rights)) {
            Assert (Test-EnumName ([System.Security.AccessControl.RegistryRights]) $right) "$name uses a valid registry right: $right."
        }
        if ($section -in $registrySections) {
            Assert ($name -cmatch '^HKLM:\\(SOFTWARE|SYSTEM|SAM|SECURITY)(\\|$)') "$name is a machine key under HKLM."
        } else {
            Assert ($name -notmatch '^(HK|\\)') "$name is relative to the user hive."
        }
        if ($t.PSObject.Properties['propagation']) {
            Assert ($section -eq 'registry_existing') "${name}: propagation is only read from registry_existing."
            Assert ($t.propagation -ceq 'NoPropagateInherit' -and $t.inherit) "$name uses NoPropagateInherit with inheritance."
        }
    }
}

foreach ($section in @('files', 'user_files')) {
    foreach ($t in $targets.$section) {
        $name = if ($t.PSObject.Properties['path']) { $t.path } else { $t.relpath }
        foreach ($right in @($t.rights)) {
            Assert (Test-EnumName ([System.Security.AccessControl.FileSystemRights]) $right) "$name uses a valid file right: $right."
        }
    }
}

# Older WELA versions create every absent key in 'registry' and 'user_registry'. Keys whose mere
# existence changes Windows must only appear in the *_existing sections, which those versions ignore.
$mustNotCreate = @(
    '\Control\MiniNt', '\Windows Error Reporting\LocalDumps', '\SilentProcessExit\', '\Office test\', '\AppCertDlls',
    '\Policies\', '\Windows Defender\', '\Image File Execution Options\', '\Classes\'
)
foreach ($section in @('registry', 'user_registry')) {
    foreach ($t in $targets.$section) {
        $name = if ($t.PSObject.Properties['path']) { $t.path } else { $t.key }
        foreach ($pattern in $mustNotCreate) {
            # Existing September targets that WELA already provisions are allowed, and so are empty containers.
            if ($name -like "*$pattern*" -and $name -notmatch '\\Policies\\Explorer\\Run$|\\Policies\\Microsoft\\Windows\\System\\Scripts$|\\Windows Defender\\Exclusions$|\\Classes\\Protocols\\(Handler|Filter)$|\\Image File Execution Options$') {
                throw "FAILED: $name in $section would be created when absent."
            }
        }
    }
}
$script:assertions++
Assert (@($targets.registry_existing | Where-Object { $_.path -eq 'HKLM:\SYSTEM\CurrentControlSet\Control' -and $_.propagation -eq 'NoPropagateInherit' }).Count -eq 1) 'Control is audited one level deep, not as a whole tree.'
Assert (@($targets.registry_existing | Where-Object { $_.path -like '*\Windows Error Reporting\LocalDumps' }).Count -eq 1) 'WER LocalDumps is audited only where it exists: an empty key enables crash dumps.'

[Console]::WriteLine("PASS: $script:assertions SACL target assertions.")
exit 0
