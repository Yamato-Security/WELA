# Load the command as help only. No host reads or writes, including on Windows.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../WELA.ps1') help 6>$null
$script:assertions = 0
function Assert($Value, [string]$Message) {
    if (-not $Value) { throw "FAILED: $Message" }
    $script:assertions++
}
# Backup and restore guards. Use in-memory policy and SACL images so these
# cases can run without a Windows host or any actual changes.
& {
    $id = (New-WelaSaclBackup).Id
    Assert ($id -cmatch $WelaSaclBackupPattern -and $id -cnotmatch $WelaIisBackupPattern) 'Backup IDs cannot cross the IIS and SACL commands.'
    $key = 'MACHINE\SOFTWARE\Microsoft\Netsh'
    $target = [pscustomobject]@{ NativeName=$key; NativeType=4; Kind='Registry'; Display='Netsh' }
    $data = @{
        Answer = ''; Mutate = $false; Silent = $false; Policy = 3; Acl = 'new'; Writes = @(); Reads = 0
        Saved = [pscustomobject]@{ Complete=$true; Items=@(
            [pscustomobject]@{ Group='AuditPolicy'; Key='Registry'; Before=2; After=3 }
            [pscustomobject]@{ Group='Sacl'; Key=$key; Before='old'; After='middle' }
            [pscustomobject]@{ Group='Sacl'; Key=$key; Before='middle'; After='new' }
        ) }
    }
    function Enable-WelaPrivilege { @{ SeSecurityPrivilege=$true } }
    function Read-WelaSaclBackup { $data.Saved }
    function Get-WelaSaclObjects { $target; if ($data.Extra) { $data.Extra } }
    function Get-WelaExplicitSaclImage($Image) { $Image }
    function ConvertTo-WelaIisSaclImage($Acl) { $Acl }
    function Merge-WelaSaclImage($Original, $Current) { $Original }
    function Read-WelaIisRawSacl($Object) {
        $data.Reads++
        if ($Object.NativeName -ne $key) {
            $data.ExtraReads++
            throw [ComponentModel.Win32Exception]::new($data.ReadError)
        }
        if ($data.Vanished) { throw [ComponentModel.Win32Exception]::new(2) }
        $data.Acl
    }
    function Get-WelaIisAuditPolicyMask { $data.Reads++; $data.Policy }
    function Set-WelaIisSaclImage($Object, $New) {
        $data.Writes += 'Sacl'
        if (-not $data.Silent) { $data.Acl = $New }
    }
    function Set-WelaSaclPolicyMask($Name, $Mask) { $data.Writes += 'Policy'; $data.Policy = $Mask }
    function Read-Host {
        if ($data.Mutate) { $data.Policy = 1 }
        if ($data.Vanish) { $data.Vanished = $true }
        $data.Answer
    }
    function Refuses([string]$Pattern, [switch]$Prompt) {
        try { Restore-WelaSaclBackup $id -Auto:(-not $Prompt) 6>$null }
        catch { return ($_.Exception.Message -match $Pattern) }
        return $false
    }

    $data.Saved.Complete = $false
    Assert ((Refuses 'interactive review') -and -not $data.Reads) 'An interrupted backup must never be restored unattended.'
    $data.Saved.Complete = $true
    Restore-WelaSaclBackup $id 6>$null
    Assert (-not $data.Writes.Count -and $data.Reads -eq 2) 'Enter declines the restore, with one check per distinct setting.'
    $data.Answer = 'y'
    $data.Mutate = $true
    Assert ((Refuses 'post-change state' -Prompt) -and -not $data.Writes.Count) 'Confirmation-time drift blocks all writes.'
    $data.Policy = 3
    $data.Mutate = $false
    $data.Acl = 'unrelated'
    Assert ((Refuses 'post-change state') -and -not $data.Writes.Count) 'Later SACL edits block policy rollback too.'
    $data.Acl = 'new'
    $data.Silent = $true
    Assert ((Refuses 'verification failed') -and ($data.Writes -join ',') -eq 'Sacl') 'A silent write failure stops before changing policy.'
    $data.Writes = @()
    $data.Silent = $false
    Restore-WelaSaclBackup $id 6>$null
    Assert ($data.Acl -ceq 'old' -and $data.Policy -eq 2 -and ($data.Writes -join ',') -eq 'Sacl,Policy') 'Restore collapses multiple writes to the original and restores policy last.'
    Restore-WelaSaclBackup $id -Auto 6>$null
    Assert ($data.Writes.Count -eq 2) 'A second restore makes no changes.'
    $removed = 'MACHINE\SYSTEM\CurrentControlSet\Services\Uninstalled\Parameters'
    $data.Saved.Items += [pscustomobject]@{ Group='Sacl'; Key=$removed; Before='old'; After='new' }
    $data.Acl = 'new'
    $out = Restore-WelaSaclBackup $id -Auto 6>&1 | Out-String
    Assert ($out.Contains("[SKIPPED] $removed") -and -not $data.ExtraReads -and $data.Acl -eq 'old') 'Removed targets are reported, never read from the backup path, and do not block other entries.'
    $data.Extra = [pscustomobject]@{ NativeName=$removed; NativeType=4; Kind='Registry'; Display='Example'; Status='Absent'; ProfilePath=$null }
    $data.Acl = 'new'
    $out = Restore-WelaSaclBackup $id -Auto 6>&1 | Out-String
    Assert ($out.Contains("[SKIPPED] $removed") -and -not $data.ExtraReads -and $data.Acl -eq 'old') 'A confirmed absence during expansion is skipped.'
    $data.Extra.Status = ''
    $data.ReadError = 2
    $data.Acl = 'new'
    $out = Restore-WelaSaclBackup $id -Auto 6>&1 | Out-String
    Assert ($out.Contains("[SKIPPED] $removed") -and $data.ExtraReads -eq 1 -and $data.Acl -eq 'old') 'A missing key during inspection is not revisited or recreated.'
    $data.Writes = @()
    $data.Acl = 'new'
    $data.ReadError = 5
    Assert ((Refuses 'Nothing was changed') -and -not $data.Writes.Count) 'Denied reads must not be treated as absent.'
    $data.Extra.Status = 'Unknown'
    Assert ((Refuses 'Cannot verify audit target') -and -not $data.Writes.Count) 'A redirected or unreadable target blocks all writes.'
    $data.Extra.NativeName = $removed.Replace('Uninstalled', '*')
    Assert ((Refuses 'Cannot enumerate') -and -not $data.Writes.Count) 'An enumeration failure is not a service uninstall.'
    $data.Extra = $null
    $data.Vanish = $true
    Assert ((Refuses 'Nothing was changed' -Prompt) -and -not $data.Writes.Count) 'A disappearance after confirmation is a change of plan.'
    $data.Vanished = $false
    $data.Vanish = $false
    $data.Policy = 3
    Restore-WelaSaclBackup $id -Auto -Control AuditPolicy 6>$null
    Assert ($data.Policy -eq 2 -and $data.Writes.Count -eq 1) 'Policy-only restore does not need the SACL catalog or profiles.'
    $data.Saved.Items[0].Key = 'DetailedFileShare'
    Assert (Refuses 'Invalid SACL audit policy') 'A policy checked by audit-sacl is not necessarily writable.'

    $data.Writes = @()
    $journal = New-WelaSaclBackup
    function Write-WelaSaclRecord { throw 'disk full' }
    $rejected = $false
    try { Enable-WelaSaclPolicies $journal 6>$null } catch { $rejected = $_.Exception.Message -match 'disk full' }
    Assert ($rejected -and -not $data.Writes.Count) 'Backup failure prevents an unprotected policy write.'
    $rejected = $false
    try { Set-WelaBackedUpSacl $journal $target @{ Before = 'old'; After = 'new' } } catch { $rejected = $_.Exception.Message -match 'disk full' }
    Assert ($rejected -and -not $data.Writes.Count) 'Backup failure prevents an unprotected SACL write.'
}

# A native registry write refusal is skippable. Backup, read, verification and
# file errors must never be hidden behind the protected-key exception.
& {
    $state = @{ Reads=0; Writes=0; ReadError=0; WriteError=5 }
    $registry = [pscustomobject]@{ NativeName='MACHINE\SOFTWARE\Example\Agent'; NativeType=4; Kind='Registry'; Display='Third-party agent' }
    $change = @{ Before='old'; After='new' }
    function Get-WelaIisSaclChange { $change }
    function Get-WelaExplicitSaclImage($Image) { $Image }
    function ConvertTo-WelaIisSaclImage($Acl) { $Acl }
    function Write-WelaSaclRecord($Journal) { $Journal.Count++ }
    function Test-WelaLocalSaclPath { $false }
    function Read-WelaIisRawSacl {
        $state.Reads++
        if ($state.ReadError -eq $state.Reads) { throw [ComponentModel.Win32Exception]::new(5) }
        'old'
    }
    function Set-WelaIisSaclImage {
        $state.Writes++
        if ($state.WriteError) { throw [ComponentModel.Win32Exception]::new($state.WriteError) }
    }
    $journal = New-WelaSaclBackup
    $out = Set-WelaRegistrySacl $registry $journal 6>&1 | Out-String
    Assert ($out -match '\[SKIPPED\] Third-party agent' -and $out -match 'audit-sacl' -and $out -notmatch '\[OK\]|Defender') 'A denied third-party registry write is visible and not credited.'
    Assert ($state.Writes -eq 1 -and $journal.Count -eq 1 -and $journal.Skipped.Contains(0) -and -not $journal.Latest.Count) 'A denied write has no restorable change.'
    $state.ReadError = 2
    $failed = $false
    try { Set-WelaRegistrySacl $registry $journal } catch { $failed = $true }
    Assert ($failed -and $state.Writes -eq 1 -and $journal.Skipped.Contains(1)) 'Denied pre-write reads fail and exclude the unwritten entry.'
    $file = [pscustomobject]@{ NativeName='C:\Example.txt'; NativeType=1; Kind='FileSystem'; Flags=192 }
    $failed = $false
    try { Set-WelaBackedUpSacl $journal $file $change } catch { $failed = $true }
    Assert ($failed -and $journal.Skipped.Contains(2)) 'A denied file write still fails.'
    $state.WriteError = 32
    $failed = $false
    try { Set-WelaRegistrySacl $registry $journal } catch { $failed = $true }
    Assert ($failed -and -not $journal.Skipped.Contains(3)) 'An ambiguous failure stays in the restore journal.'
    $state.WriteError = 0
    $state.ReadError = 6
    $failed = $false
    try { Set-WelaRegistrySacl $registry $journal } catch { $failed = $true }
    Assert ($failed -and $state.Reads -eq 6 -and -not $journal.Skipped.Contains(4)) 'A denied readback remains a failure and keeps the preimage.'
}

& {
    $calls = @{ Attempts=0; Delays=0 }
    function Start-Sleep($Milliseconds) { if ($Milliseconds -eq 500) { $calls.Delays++ } }
    function Invoke-WelaSaclHiveCommand($Arguments) {
        $calls.Attempts++
        [pscustomobject]@{ ExitCode=[int]($calls.Attempts -eq 1); Message='busy' }
    }
    Close-WelaSaclProfile 'S-1-5-21-1'
    Assert (-not $calls.Attempts) 'A previously loaded profile is never unloaded.'
    Close-WelaSaclProfile ('WELA_' + [guid]::NewGuid().ToString('N'))
    Assert ($calls.Attempts -eq 2 -and $calls.Delays -eq 1) 'An initial unload failure waits and then succeeds on retry.'
}

& {
    $calls = @{ Profiles=@(); Services=0; Closed=0; Finished=0; BackupError=$false }
    function Enable-WelaPrivilege { @{ SeSecurityPrivilege=$true } }
    function Read-WelaSaclCatalog { @{} }
    function Get-WelaSaclDefinitions {
        [pscustomobject]@{ User=$true; Kind='Registry'; Service=$false }
        [pscustomobject]@{ User=$false; Kind='Registry'; Service=$true }
    }
    function Get-WelaUserProfiles { foreach ($n in 1,2) { [pscustomobject]@{ Sid="Profile$n" } } }
    function Open-WelaSaclProfile($Profile) { $Profile.Sid }
    function Get-WelaSaclObjects($Defs,$Profile) { if ($Profile) { [pscustomobject]@{ Display=$Profile.Sid; Kind='Registry' } } }
    function Set-WelaRegistrySacl($Object,$Journal) {
        $calls.Profiles += $Object.Display
        if ($calls.BackupError) { $Journal.Failed=$true; throw 'journal failed' }
    }
    function Close-WelaSaclProfile($Mount) {
        if ($Mount) { $calls.Closed++ }
        if ($Mount -eq 'Profile1') { throw 'profile still mounted' }
    }
    function Set-WelaServiceAuditing { $calls.Services++ }
    function Complete-WelaSaclBackup { $calls.Finished++ }
    $failure = ''
    try { Set-AuditSacl -Control Sacl -Auto 6>$null } catch { $failure = $_.Exception.Message }
    Assert ($failure -match 'unload failures: 1' -and $calls.Closed -eq 2 -and $calls.Finished -eq 1) 'A permanent unload failure fails the run after all cleanup.'
    Assert (($calls.Profiles -join ',') -eq 'Profile1,Profile2' -and $calls.Services -eq 1) 'Later profiles and service targets are still processed.'
    $calls.BackupError = $true
    $failure = ''
    try { Set-AuditSacl -Control Sacl -Auto 6>$null } catch { $failure = $_.Exception.Message }
    Assert ($failure -match 'journal failed' -and $calls.Profiles.Count -eq 3 -and $calls.Services -eq 1) 'Cleanup does not hide a journal error or permit further writes.'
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

# Service templates, upgrade policy and rule reporting without registry access.
$svcDefs = @($standard | Where-Object Service)
Assert-WelaServiceMigrationPlan $svcDefs
$partialPlan = @($svcDefs | Where-Object ServiceLeaf -ne 'NetworkProvider')
$rejected = $false
try { Assert-WelaServiceMigrationPlan $partialPlan } catch { $rejected = $_.Exception.Message -match 'Incomplete' }
Assert $rejected 'Migration refuses a partial catalog before replacing entries.'
$rootDef = $svcDefs | Where-Object Path -eq $WelaServicesRoot
Assert (@($rootDef).Count -eq 1 -and $rootDef.Flags -eq 198) 'Current WELA ignores the broad service entry for legacy clients.'
Assert (-not @($svcDefs | Where-Object Provision).Count) 'No new service key is provisioned.'
$legacyAces = @(
    (Ace 6 194), (Ace 6 210), (Ace 6 194 'S-1-5-18'), (Ace 6 194 'S-1-1-0' $false),
    (Ace 6 66), (Ace 6 198), (Ace 0x10006 194), (Ace 6 202), (Ace 7 194)
)
Assert ((@(Get-WelaLegacyServiceIndex $legacyAces 6) -join ',') -eq '0') 'Only the exact old explicit WinSock entry is eligible.'
Assert ((@(Get-WelaLegacyServiceIndex $legacyAces 0x10006) -join ',') -eq '6') 'Only the exact old explicit Services entry is eligible.'
Assert (-not (Test-WelaExplicitServiceEntry $legacyAces $rootDef)) 'Broader or inherited coverage cannot stand in for a replacement.'
Assert (Test-WelaExplicitServiceEntry @((Ace 0x10006 70),(Ace 0x10006 134)) $rootDef) 'Separate explicit entries with the right scope cover both outcomes.'
$classes = @($standard | Where-Object { $_.Path.Contains('\Classes\*\ShellEx\') })
$classObjects = @(Get-WelaSaclObjects $classes)
$views = if ([Environment]::Is64BitOperatingSystem) { 4 } else { 2 }
Assert ($classObjects.Count -eq $views -and -not @($classObjects | Where-Object { $_.Status -or -not $_.NativeName.Contains('\Classes\*\') }).Count) 'ShellEx entries address the literal star in the native view and Wow6432Node.'
$script:enumerations = 0
function Get-WelaServiceNames {
    $script:enumerations++
    'WinSock2'
    'Example[1]'
}
$expanded = @(Get-WelaSaclObjects $svcDefs)
Assert ($script:enumerations -eq 1 -and @($expanded | Where-Object { $_.Display.Contains('\Example[1]\') }).Count -eq 4) 'Expand only the service component once, keeping service names literal.'
# Exercise the same templates used by both read-only reporting and migration.
& {
    $instanceKeys = @("$WelaServicesRoot\*\Instances","$WelaServicesRoot\*\Parameters\Instances","$WelaServicesRoot\null\Instance")
    foreach ($path in $instanceKeys) {
        $def = @($svcDefs | Where-Object Key -eq $path)
        Assert ($def.Count -eq 1 -and $def[0].Flags -eq 194 -and $def[0].Mask -eq 2 -and -not $def[0].Provision) "Protect existing instance children for $path."
        $rejected = $false
        try { Assert-WelaServiceMigrationPlan @($svcDefs | Where-Object Key -ne $path) } catch { $rejected = $_.Exception.Message -match 'Incomplete' }
        Assert $rejected "No migration without $path."
    }
    $instanceRules = @($rules | Where-Object { $_.id -match '^(42144fcb-|a36fab91-)' })
    $instanceMap = @($map | Where-Object Id -in $instanceRules.id)
    $instanceObjects = @($expanded | Where-Object Key -in $instanceKeys)
    function Read-WelaIisSaclAces {
        param($Target)
        if ($Target.Key -eq $instanceKeys[2] -or $Target.Display -eq "$WelaServicesRoot\Example[1]\$layout") {
            Ace 2 $flags
        } else { throw [ComponentModel.Win32Exception]::new(2) }
    }
    foreach ($layout in 'Instances','Parameters\Instances') {
        foreach ($flags in 192,194) {
            $snapshot = @(Read-WelaSaclObjects $instanceObjects $policies)
            $scored = @(Get-WelaSaclRuleResults $instanceRules $snapshot $policies $instanceMap)
            $expected = if ($flags -eq 194) { 'Ready' } else { 'Missing' }
            Assert ($scored.Count -eq 2 -and -not @($scored | Where-Object { $_.SaclStatus -ne $expected -or ($expected -eq 'Ready' -and $_.Verified -ne 1) }).Count) "Verify inherited SetValue for $layout and null\Instance with flags $flags."
        }
    }
}

& {
    function Get-WelaServiceNames { 'Ordinary'; 'WdFilter'; 'WdNisSvc'; 'NewService' }
    $dllRule = $rules | Where-Object id -like '7d12e91a-*'
    $dllMap = $map | Where-Object Id -eq $dllRule.id
    $objects = @(Get-WelaSaclObjects @($svcDefs | Where-Object ServiceLeaf -eq 'Parameters'))
    function Read-WelaIisSaclAces {
        param($Target)
        if ($Target.Display -eq "$WelaServicesRoot\Ordinary\Parameters") { Ace 2 192 }
        if ($Target.Display -eq "$WelaServicesRoot\WdFilter\Parameters") {
            if ($blockRead) { throw [ComponentModel.Win32Exception]::new(5) }
            if ($defenderFlags) { Ace 2 $defenderFlags }
        }
    }
    $rows = @(Read-WelaSaclObjects $objects $policies)
    $regular = @($rows | Where-Object Sacl -ne Missing)
    $result = Get-WelaSaclRuleResults $dllRule $regular $policies $dllMap
    Assert ($result.SaclStatus -eq 'Ready' -and $result.Verified -eq 1 -and $result.ProtectedScope -eq 2 -and $result.Unverified -eq 0) 'Defender scope exceptions neither supply nor prevent verified coverage.'
    Assert ($result.SaclReason -match 'WdFilter' -and $result.SaclReason -match 'WdNisSvc') 'Both uncovered Defender keys are named in the rule report.'
    $result = Get-WelaSaclRuleResults $dllRule @($regular | Where-Object Sacl -eq ProtectedScope) $policies $dllMap
    Assert ($result.SaclStatus -eq 'ProtectedScope' -and $result.Verified -eq 0 -and -not (Test-WelaSaclRuleUsable $result $true)) 'Exceptions alone cannot supply coverage.'
    $result = Get-WelaSaclRuleResults $dllRule $rows $policies $dllMap
    Assert ($result.SaclStatus -eq 'Partial' -and $result.Unverified -eq 1 -and $result.SaclReason -match 'NewService' -and -not (Test-WelaSaclRuleUsable $result $true)) 'A new or missing ordinary service remains a gap.'
    $wd = $objects | Where-Object Display -eq "$WelaServicesRoot\WdFilter\Parameters"
    $blockRead = $true
    Assert ((Read-WelaSaclObjects $wd $policies).Sacl -eq 'Unknown') 'Read errors are never classified as protected.'
    $blockRead = $false
    $defenderFlags = 192
    Assert ((Read-WelaSaclObjects $wd $policies).Sacl -eq 'Present') 'Verified Defender entries are credited.'
    $defenderFlags = 144
    Assert ((Read-WelaSaclObjects $wd $policies).Sacl -eq 'Missing') 'Inherited failure-only coverage cannot be silently retired.'
    $defenderFlags = 0
    $wd.Key = $wd.Display
    Assert ((Read-WelaSaclObjects $wd $policies).Sacl -eq 'Missing') 'The exception never applies to an individually configured target.'
}

& {
    # Duplicate legacy entries can originate outside WELA. Ordinary runs must
    # leave them untouched while an explicit removal must stop before writing.
    function Read-WelaIisRawSacl { param($Target) $Target }
    function ConvertTo-WelaIisAceRows {
        param($Acl)
        $oldMask = if ($Acl.Display -eq $WelaServicesRoot) { 0x10006 } else { 6 }
        Ace $Acl.Mask $Acl.Flags
        Ace $oldMask 194
        Ace $oldMask 194
    }
    function Set-WelaServiceImage { throw 'Unexpected service write.' }
    foreach ($key in $WelaServicesRoot,$WelaWinSockParameters) {
        $root = $expanded | Where-Object Display -eq $key
        $roots = @{ $key = $root }
        $note = Complete-WelaServiceMigration $roots 6>&1 | Out-String
        Assert ($note -match 'was preserved') "Ordinary configuration preserves duplicate entries on $key."
        $rejected = $false
        try { Complete-WelaServiceMigration $roots -Migrate } catch { $rejected = $_.Exception.Message -match 'Ambiguous duplicate' }
        Assert $rejected "Explicit migration refuses ambiguous duplicates on $key."
    }
}

$wsDefs = @($all | Where-Object { $_.Group -eq 'check' -and $_.Path.StartsWith($WelaWinSockParameters) })
$wsRules = @($rules | Where-Object { $_.id -match '^(0ea81575-|e06345ae-)' })
$wsMap = @($map | Where-Object { $_.Id -in $wsRules.id })
function Read-WelaIisSaclAces {
    param($Target)
    if ($Target.Display -eq $WelaWinSockParameters) { Ace 2 192 }
    elseif ($script:catalogs) { Ace 2 210 }
}
foreach ($script:catalogs in $false,$true) {
    $wsRows = @(Read-WelaSaclObjects (Get-WelaSaclObjects $wsDefs) $policies)
    $wsResult = @(Get-WelaSaclRuleResults $wsRules $wsRows $policies $wsMap)
    $expected = if ($script:catalogs) { 'Ready' } else { 'Missing' }
    Assert (($wsResult | Where-Object Id -like '0ea8157*').SaclStatus -eq 'Ready') 'AutodialDLL needs a direct write on Parameters.'
    Assert (($wsResult | Where-Object Id -like 'e06345a*').SaclStatus -eq $expected) 'WinSock catalog descendants are checked separately.'
}

# A missing optional service key is safe only on first inspection. Check that
# access denials do not hide read errors or the loss of inherited coverage.
& {
    $protected = ($expanded | Where-Object Display -eq "$WelaServicesRoot\Example[1]\Parameters").PSObject.Copy()
    $protected.Display = "$WelaServicesRoot\WdFilter\Parameters"
    function Get-WelaIisSaclChange {
        param($Target, [switch]$ExplicitScope)
        if ($initialError) { throw [ComponentModel.Win32Exception]::new($initialError) }
        [pscustomobject]@{ Before = 'old'; After = 'new' }
    }
    function Set-WelaServiceImage {
        param($Target,$Change)
        if ($writeError -eq 5) { return 'Protected' }
        throw [ComponentModel.Win32Exception]::new($writeError)
    }
    function Read-WelaIisSaclAces { param($Target) if ($inherited) { Ace 2 210 } }
    $initialError = 2
    Assert ((Set-WelaServiceEntry $protected -AllowAbsent) -eq 'Absent') 'Optional initially missing keys are skipped.'
    $initialError = 5
    $denied = $false
    try { $null = Set-WelaServiceEntry $protected -AllowAbsent } catch { $denied = $_.Exception.GetBaseException().NativeErrorCode -eq 5 }
    Assert $denied 'Access denied on the initial inspection is a failure even for Defender.'
    $initialError = 0
    $writeError = 2
    $disappeared = $false
    try { $null = Set-WelaServiceEntry $protected -AllowAbsent } catch { $disappeared = $_.Exception.GetBaseException().NativeErrorCode -eq 2 }
    Assert $disappeared 'A key disappearing during configuration blocks migration.'
    $writeError = 5
    $inherited = $true
    $denied = $false
    try { $null = Set-WelaServiceEntry $protected } catch { $denied = $_.Exception.GetBaseException().NativeErrorCode -eq 5 }
    Assert $denied 'Protected keys with an inherited audit cannot be skipped during migration.'
    $inherited = $false
    Assert ((Set-WelaServiceEntry $protected) -eq 'Protected') 'A protected Defender key with no inherited audit is reported separately.'
    $driver = ($expanded | Where-Object Display -eq "$WelaServicesRoot\Example[1]\Instances").PSObject.Copy()
    $driver.Display = "$WelaServicesRoot\WdFilter\Instances"
    Assert ((Set-WelaServiceEntry $driver) -eq 'Protected') 'A denied Defender minifilter key without inherited coverage is reported.'
    Assert ((Read-WelaSaclObjects $driver $policies).Sacl -eq 'ProtectedScope') 'Report a readable, uncovered Defender instance in its own scope.'
    $inherited = $true
    $denied = $false
    try { $null = Set-WelaServiceEntry $driver } catch { $denied = $_.Exception.GetBaseException().NativeErrorCode -eq 5 }
    Assert $denied 'Never retire instance auditing inherited by a protected key.'
    $inherited = $false
    $driver.Display = "$WelaServicesRoot\OtherFilter\Instances"
    Assert ((Read-WelaSaclObjects $driver $policies).Sacl -eq 'Missing') 'Other driver roots must have their own auditing.'
    $protected.Display = "$WelaServicesRoot\Example\Parameters"
    $denied = $false
    try { $null = Set-WelaServiceEntry $protected } catch { $denied = $_.Exception.GetBaseException().NativeErrorCode -eq 5 }
    Assert $denied 'The migration exception does not apply to other services.'
    Assert ((Set-WelaServiceEntry $protected -SkipDeniedWrite) -eq 'Protected') 'Ordinary configuration can report a protected third-party service without removing inherited entries.'
}

# Any enumeration or replacement failure blocks legacy removal. Only genuine
# missing optional keys are allowed to pass as absent.
$script:attempts = 0
$script:retired = 0
function Set-WelaServiceEntry {
    param($Target, [switch]$AllowAbsent)
    $script:attempts++
    if ($Target.Display.Contains('\Example[1]\')) {
        if ($AllowAbsent -and $script:winError -eq 2) { return 'Absent' }
        throw [ComponentModel.Win32Exception]::new($script:winError)
    }
    'Present'
}
function Get-WelaServiceTrim {
    param($Target)
    $script:retired++
    [pscustomobject]@{ Target = $Target; Mask = 6 }
}
$script:winError = 5
$rejected = $false
try { Set-WelaServiceAuditing $svcDefs -Migrate 6>$null } catch { $rejected = $_.Exception.Message -match 'Could not verify 4 service' }
Assert ($rejected -and $script:retired -eq 0) 'An access denial on a wildcard target stops migration and reports failures.'
$script:winError = 2
$script:attempts = 0
Set-WelaServiceAuditing $svcDefs 6>$null
Assert ($script:retired -eq 2 -and $script:attempts -eq $expanded.Count) 'Absent optional service keys do not prevent inspection of both legacy entries.'
$script:enumerations = 0
function Get-WelaServiceNames { $script:enumerations++; throw [UnauthorizedAccessException]::new('fixture') }
$script:attempts = 0
$blocked = @(Get-WelaSaclObjects $svcDefs | Where-Object Status -eq Unknown)
Assert ($blocked.Count -eq 4 -and $script:enumerations -eq 1) 'An enumeration error leaves all service templates Unknown.'
$rejected = $false
try { Set-WelaServiceAuditing $svcDefs -Migrate 6>$null } catch { $rejected = $_.Exception.Message -match 'Cannot enumerate' }
Assert ($rejected -and -not $script:attempts) 'No service writes after failed enumeration.'

# Simulate a failed read-back of the second removal after the first succeeded.
$mockRoots = @{}
foreach ($obj in $expanded) {
    if ($obj.Display -in $WelaServicesRoot,$WelaWinSockParameters) { $mockRoots[$obj.Display] = $obj }
}
$script:writes = @()
$script:restored = @()
function Set-WelaServiceImage { param($Target, $Change) $script:writes += $Target.Display }
function Set-WelaServiceEntry { param($Target) $script:restored += "$($Target.Display)|$($Target.Flags)|$($Target.Mask)" }
function Get-WelaServiceTrim {
    param($Target)
    $mask = if ($Target.Display -eq $WelaServicesRoot) { 0x10006 } else { 6 }
    [pscustomobject]@{ Target = $Target; Mask = $mask }
}
Complete-WelaServiceMigration $mockRoots 6>$null
Assert (-not $script:writes.Count) 'Ordinary configuration keeps old entries in place.'
$rejected = $false
try { Complete-WelaServiceMigration $mockRoots @($rootDef) -Migrate 6>$null } catch { $rejected = $_.Exception.Message -match 'replacement audit entry is missing' }
Assert ($rejected -and -not $script:writes.Count) 'A replacement lost after the initial installation stops both removals.'
$rejected = $false
try { Complete-WelaServiceMigration $mockRoots -Migrate 6>$null } catch { $rejected = $_.Exception.Message -match 'Could not verify the upgrade' }
Assert ($rejected -and ($script:writes -join ',') -eq "$WelaWinSockParameters,$WelaServicesRoot") 'Verify the narrower child first and remove the parent last.'
Assert ($script:restored -contains "$WelaWinSockParameters|194|6" -and $script:restored -contains "$WelaServicesRoot|194|65542") 'Restore the prior audit rights if migration verification fails.'

# A concurrent edit on the second key must not be rolled back by WELA.
$script:restored = @()
function Set-WelaServiceImage {
    param($Target, $Change)
    if ($Target.Display -eq $WelaServicesRoot) { throw 'concurrent edit' }
}
$rejected = $false
try { Complete-WelaServiceMigration $mockRoots -Migrate 6>$null } catch { $rejected = $_.Exception.Message -match 'concurrent edit' }
Assert ($rejected -and $script:restored.Count -eq 1 -and $script:restored[0] -eq "$WelaWinSockParameters|194|6") 'Only undo entries actually changed by this run.'

[Console]::WriteLine("PASS: $script:assertions SACL coverage assertions.")
