# Load the command as help only. No host reads or writes, including on Windows.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../WELA.ps1') help 6>$null
$script:assertions = 0
function Assert($Value, [string]$Message) {
    if (-not $Value) { throw "FAILED: $Message" }
    $script:assertions++
}
function Ace([int]$Mask, [int]$Flags, [string]$Sid = 'S-1-1-0', [bool]$Ordinary = $true) {
    [pscustomobject]@{ Mask = $Mask; Flags = $Flags; Sid = $Sid; Ordinary = $Ordinary }
}
Assert ((Get-WelaIisSaclMask @() 64) -eq 0) 'An empty SACL provides no rights.'
Assert ((Get-WelaIisSaclMask @((Ace 2 128)) 64) -eq 0) 'A failure entry does not cover a successful operation.'
Assert ((Get-WelaIisSaclMask @((Ace 2 64)) 192) -eq 0) 'Configuration checks both success and failure.'
Assert ((Get-WelaIisSaclMask @((Ace 2 64),(Ace 2 128)) 192) -eq 2) 'Separate outcomes can cover the same right.'
Assert ((Get-WelaIisSaclMask @((Ace 2 83),(Ace 4 67)) 67) -eq 6) 'Split and inherited directory rights combine.'
Assert ((Get-WelaIisSaclMask @((Ace 2 66),(Ace 4 65)) 67) -eq 0) 'Directory and object inheritance are independent.'
Assert ((Get-WelaIisSaclMask @((Ace 2 70)) 66) -eq 0) 'NoPropagate cannot cover a full subtree.'
Assert ((Get-WelaIisSaclMask @((Ace 2 66)) 70) -eq 2) 'Full inheritance covers immediate children.'
Assert ((Get-WelaIisSaclMask @((Ace 2 74)) 66) -eq 0) 'InheritOnly does not cover the object itself.'
Assert ((Get-WelaIisSaclMask @((Ace 2 74),(Ace 2 64)) 66) -eq 2) 'Separate object and child ACEs can cover both.'
Assert ((Get-WelaIisSaclMask @((Ace 2 64 'S-1-5-18'),(Ace 2 64 'S-1-1-0' $false)) 64) -eq 0) 'Specific principals and conditional ACEs cannot certify Everyone.'

$cfg = Get-Content $SaclTargetsPath -Raw -Encoding UTF8 | ConvertFrom-Json
$standard = @(Get-WelaSaclDefinitions $cfg)
$optional = @(Get-WelaSaclDefinitions $cfg -IncludeNoisy)
$all = @(Get-WelaSaclDefinitions $cfg -IncludeNoisy -Inspect)
$rules = @(Get-WelaSaclRules (Get-Content $SecurityRulesPath -Raw -Encoding UTF8 | ConvertFrom-Json))
$map = @(Import-Csv $SaclRulesPath -Encoding UTF8)
Assert ($standard.Count -gt 250 -and $optional.Count -gt $standard.Count -and $all.Count -gt $optional.Count) 'Optional and audit-only groups are disjoint.'
Assert (-not @($standard | Where-Object Group -ne 'default').Count) 'No high-volume read targets by default.'
Assert (-not @($optional | Where-Object Group -eq 'check').Count) 'Read-only descendant probes never become configuration targets.'
Assert (-not @($all | Where-Object { $_.Group -ne 'default' -and $_.Provision }).Count) 'New groups never provision absent objects.'
Assert (-not @($all | Group-Object Key | Where-Object Count -gt 1).Count) 'No duplicate object keys within a group.'
Assert (@($optional | Where-Object { $_.Group -eq 'noisy' -and $_.Path -like '*\Services' -and $_.Mask -eq 0x20000 }).Count -eq 1) 'Service reads explicitly audit READ_CONTROL.'
Assert (@($standard | Where-Object { $_.Path -like '*\ScreenConnect\App_Extensions' -and $_.Mask -eq 6 }).Count -eq 2) 'Both extension folders cover WriteData and AppendData.'
Assert (@($optional | Where-Object { $_.Path -like '*\Default\Login Data' -and $_.Group -eq 'noisy' }).Count -eq 3) 'Chromium logins are opt-in.'
Assert (@($standard | Where-Object { $_.Path -like '*\TaskCache*' -or $_.Path -like '*\User Shell Folders' }).Count -eq 0) 'Task cache and shell-folder activity are opt-in.'
$userProfile = [pscustomobject]@{ Sid = 'S-1-5-21-1234'; Path = 'C:\Users\Example'; Loaded = $false }
$userKey = $all | Where-Object { $_.Key -eq 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' }
$offline = Get-WelaSaclObjects $userKey $userProfile
Assert ($offline.Status -eq 'Offline') 'Verification skips unloaded hives.'
$loaded = Get-WelaSaclObjects $userKey $userProfile $userProfile.Sid
Assert ($loaded.NativeName -eq 'USERS\S-1-5-21-1234\Software\Microsoft\Windows\CurrentVersion\Run') 'Loaded hives use the correct per-user registry view.'
foreach ($unsafe in '\\server\share\profile','C:\folder\..\parent','C:\file:ads') {
    $blocked = $false
    try { $null = Test-WelaLocalSaclPath $unsafe } catch { $blocked = $true }
    Assert $blocked "Nonlocal and ambiguous file targets are rejected ($unsafe)."
}
$invalid = [pscustomobject]@{ registry_existing = @($null) }
$rejected = $false
try { $null = Get-WelaSaclDefinitions $invalid } catch { $rejected = $_.Exception.Message -match 'Empty SACL target' }
Assert $rejected 'Reject empty entries before applying an invalid catalog.'
$policies = @{ Registry = 'Success'; FileSystem = 'Success'; DetailedFileShare = 'Off' }
# A successful target snapshot, with no native I/O.
$observed = @($all | ForEach-Object {
    [pscustomobject]@{ Key = $_.Key; Kind = $_.Kind; Object = $_.Path; Sacl = 'Present'; Policy = 'Success'; SuccessMask = $_.Mask }
})
$observed += @(
    [pscustomobject]@{ Key = 'iis:AutoGenKeys'; Kind = 'Registry'; Sacl = 'Present'; Policy = 'Success'; SuccessMask = 9 }
    [pscustomobject]@{ Key = 'iis:WebAdmin'; Kind = 'FileSystem'; Sacl = 'Present'; Policy = 'Success'; SuccessMask = 1 }
)
$results = @(Get-WelaSaclRuleResults $rules $observed $policies $map)
Assert ($results.Count -eq $rules.Count -and $rules.Count -ge 313) 'Every candidate rule has a result.'
foreach ($row in $results) {
    # Newly downloaded rules are explicitly Unmapped until reviewed.
    if ($row.SaclStatus -eq 'Unmapped') { continue }
    Assert ($row.SaclStatus -in 'Ready','Partial','ManualReview','PolicyOnly') "No stale path or insufficient mask in $($row.Id)."
    Assert ($row.SaclStatus -eq 'Ready' -or $row.SaclReason) "A coverage gap has an explanation for $($row.Title)."
    Assert ($row.Unverified -eq 0) "Every reviewed root is in the catalog for $($row.Title)."
}
Assert (@($results | Where-Object SaclStatus -eq 'Ready').Count -ge 200) 'Positive controls cover the reviewed catalog.'
Assert (@($results | Where-Object { $_.Id -like '7619b71*' -and $_.SaclStatus -eq 'Partial' }).Count -eq 1) 'Browser coverage is deliberately limited.'
$service = $rules | Where-Object id -like 'd190940*'
$serviceMap = $map | Where-Object Id -eq $service.id
$serviceObject = $observed | Where-Object Key -eq $serviceMap.Targets
function ServiceState {
    (Get-WelaSaclRuleResults $service $serviceObject $policies $serviceMap).SaclStatus
}
Assert ((ServiceState) -eq 'Ready') 'Service read access requires READ_CONTROL.'
Assert ((Get-WelaSaclRuleResults $service $serviceObject $policies $serviceMap).PolicyGuid -eq $WelaIisRegistryGuid) 'A registry 4663 belongs only to Registry.'
Assert (($results | Where-Object Id -like '04e3d0d*').PolicyGuid -eq $WelaIisFileSystemGuid) 'A file 4663 belongs only to File System.'
$serviceObject.SuccessMask = 2
Assert ((ServiceState) -eq 'Missing') 'Registry writes alone do not cover service reads.'
$serviceObject.SuccessMask = 0x20000
$serviceObject.Policy = 'FailureOnly'
Assert ((ServiceState) -eq 'PolicyDisabled') 'File System success cannot rescue registry failure-only auditing.'
$serviceObject.Policy = 'Success'
foreach ($case in 'Absent','Unknown','Offline') {
    $serviceObject.Sacl = $case
    $expected = if ($case -eq 'Absent') { 'Absent' } else { 'Unknown' }
    Assert ((ServiceState) -eq $expected) "Correct state for $case."
}
$serviceObject.Sacl = 'Present'
$serviceObject = @($serviceObject, [pscustomobject]@{ Key = $serviceMap.Targets; Sacl = 'Offline'; Object = 'Unloaded fixture' })
Assert ((ServiceState) -eq 'Partial') 'One checked profile does not prove coverage for another.'
$blue = $rules | Where-Object id -like '21ead34*'
$blueMap = $map | Where-Object Id -eq $blue.id
Assert ((Get-WelaSaclRuleResults $blue @() $policies $blueMap).SaclStatus -eq 'ManualReview') 'No file or share evidence is assumed.'
$policies.DetailedFileShare = 'Success'
$alternative = Get-WelaSaclRuleResults $blue @() $policies $blueMap
Assert ($alternative.SaclStatus -eq 'Alternative') 'The independent 5145 selection remains usable.'
Assert ($alternative.PolicyGuid -eq '0CCE9244-69AE-11D9-BED3-505054503030') 'Only Detailed File Share receives credit for the 5145 branch.'
Assert ((Get-WelaSaclRuleResults $service @() $policies @()).SaclStatus -eq 'Unmapped') 'An unreviewed rule is never presumed covered.'
$cached = Get-WelaSaclReport $rules -UseCached
Assert (@($cached.Rules | Where-Object { $_.SaclStatus -notin 'Unknown','PolicyOnly' }).Count -eq 0 -and @($cached.Rules | Where-Object SaclStatus -eq PolicyOnly).Count -eq 5) 'Cached mode retains the policy distinction without inspecting or crediting live SACLs.'
# A scope limit is different from a missing or unreadable target within that scope.
$limited = @($results | Where-Object { $_.SaclStatus -eq 'Partial' -and $_.Verified -gt 0 -and $_.Unverified -eq 0 })
Assert ($limited.Count -eq @($map | Where-Object { $_.Limitation -and $_.Targets }).Count) 'Every limited mapping has verified coverage in the complete fixture.'
foreach ($row in $limited) {
    Assert ((Test-WelaSaclRuleUsable $row $false) -eq ($row.SourceStatus -notin 'deprecated','unsupported')) "Only active, verified mappings count for $($row.Title)."
}
$autorun = $results | Where-Object Title -eq 'Common Autorun Keys Modification'
Assert ((Test-WelaSaclRuleUsable $autorun $true) -and $autorun.SaclReason -match 'selected roots') 'Limited autoruns are usable and keep their scope note.'
$incomplete = Get-WelaSaclRuleResults $service $serviceObject $policies $serviceMap
Assert (-not (Test-WelaSaclRuleUsable $incomplete $true)) 'A verified target does not outweigh a real offline profile.'
$policyOnly = @($results | Where-Object SaclStatus -eq PolicyOnly)
Assert ($policyOnly.Count -eq 5) 'Only the five reviewed non-file/registry mappings defer to audit policy.'
foreach ($row in $policyOnly) {
    Assert ((Test-WelaSaclRuleUsable $row $true) -and -not (Test-WelaSaclRuleUsable $row $false)) "Preserve both baseline outcomes for $($row.Title)."
}
Assert (-not @($results | Where-Object { $_.SaclStatus -eq 'ManualReview' -and (Test-WelaSaclRuleUsable $_ $true) }).Count) 'Manual path reviews do not inherit a policy-only exemption.'
$changed = ($rules | Where-Object id -eq $policyOnly[0].Id).PSObject.Copy()
$changed.title = 'Stale metadata'
Assert ((Get-WelaSaclRuleResults $changed $observed $policies $map).SaclStatus -eq 'Unmapped') 'A changed rule cannot inherit a policy-only classification.'

# Simulate stale ProfileList entries with no host registry or file system reads.
& {
    function Get-ChildItem {
        foreach ($n in 1..5) { [pscustomobject]@{ PSChildName = "S-1-5-21-$n"; PSPath = "$n" } }
    }
    function Get-ItemProperty { param($LiteralPath) [pscustomobject]@{ProfileImagePath = "C:\Profiles\$LiteralPath"} }
    function Join-Path { 'C:\Users\Default' }
    function Test-Path { param($LiteralPath) $LiteralPath -like '*\S-1-5-21-5' }
    function Test-WelaLocalSaclPath {
        param($Path)
        if ($Path -like '*\1') { throw [IO.DirectoryNotFoundException]::new() }
        if ($Path -like '*\2') { throw [UnauthorizedAccessException]::new() }
        if ($Path -like '*\3') { return $false }
        if ($Path -like '*\5') { throw [IO.FileNotFoundException]::new() }
        return $true
    }
    $profiles = @(Get-WelaUserProfiles)
    Assert ($profiles.Count -eq 3 -and $profiles.Sid -notcontains 'S-1-5-21-1' -and $profiles.Sid -notcontains 'S-1-5-21-3') 'Deleted profile directories and non-directories do not produce phantom Offline observations.'
    Assert ($profiles.Sid -contains 'S-1-5-21-2' -and $profiles.Sid -contains 'S-1-5-21-4' -and $profiles[2].Loaded) 'Denied, offline and loaded profiles remain visible.'
}


function Read-WelaIisSaclAces {
    param($Target)
    if ($Target.Key -eq 'absent') { throw [ComponentModel.Win32Exception]::new(2) }
    if ($Target.Key -eq 'blocked') { throw [ComponentModel.Win32Exception]::new(5) }
    Ace 2 66
}
$objects = @('absent','blocked','present' | ForEach-Object {
    [pscustomobject]@{ Key = $_; Flags = 194; Mask = 2; Kind = 'Registry' }
})
$rows = @(Read-WelaSaclObjects $objects $policies)
Assert ($rows[0].Sacl -eq 'Absent' -and $rows[1].Sacl -eq 'Unknown') 'File-not-found and access-denied are distinct without parsing localized errors.'
Assert ($rows[2].Sacl -eq 'Present' -and $rows[2].SuccessMask -eq 2 -and $rows[2].FailureMask -eq 0) 'A success-only entry covers 4657.'
[Console]::WriteLine("PASS: $script:assertions SACL coverage assertions.")
