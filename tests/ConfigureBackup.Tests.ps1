# Load only the public help. All Windows resources and backup I/O below are mocked.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../WELA.ps1') help 6>$null
$script:count = 0
function Assert($Value, [string]$Message) {
    if (-not $Value) { throw "FAILED: $Message" }
    $script:count++
}
function Refused([scriptblock]$Run, [string]$Pattern) {
    try { & $Run 6>$null } catch {
        if ($_.Exception.Message -notmatch $Pattern) { throw "Expected $Pattern, got $_" }
        $script:count++
        return
    }
    throw "Expected refusal: $Pattern"
}

& {
    $roles = @{ DC=$false; CA=$null }
    function Get-WelaDomainNtlmState { @{ Applicable=$roles.DC; Readable=$true } }
    function Test-Path { $roles.DC }
    function Get-WelaBaselineCA { $roles.CA }
    $member = @(Get-WelaBaselineTargets $WelaConfigControls 6>$null)
    Assert ($member.Count -eq 68) '25 log sizes, three enabled flags, six registry settings and 34 audit subcategories.'
    Assert (@($member | Where-Object Name -eq '*').Count -eq 1) 'Use one entry for the module wildcard shared by both registry views.'
    Assert (-not ($member.Key -match 'Wow6432Node')) 'No duplicate writes to shared PowerShell policies.'
    Assert (-not ($member.Name -contains 'AuditNTLMInDomain' -or $member.Name -contains '15 Field Engineering')) 'No domain settings on a member.'
    $roles.DC = $true
    $roles.CA = 'SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\Test'
    $all = @(Get-WelaBaselineTargets $WelaConfigControls 6>$null)
    Assert ($all.Count -eq 71 -and ($all.Key | Sort-Object -Unique).Count -eq 71) 'CA and domain targets have unique IDs.'
    Assert ($all.Name -contains 'AuditNTLMInDomain' -and $all.Name -contains '15 Field Engineering' -and $all.Name -contains 'AuditFilter') 'Role-specific policy, LDAP and AD CS included.'
    foreach ($t in $all) { Assert-WelaBaselineValue $t $t.Desired }
    $sizes = @($all | Where-Object Kind -eq Size)
    Assert (@($sizes | Where-Object Desired -eq '1073741824').Count -eq 3) 'The three large log sizes did not change.'
    Assert (@($sizes | Where-Object Desired -eq '134217728').Count -eq 22) 'All other log sizes preserved.'
    foreach ($invalid in @('0','-1',' 1048576','1.5','1048576 /e:true','9223372036854775808')) {
        Refused { Assert-WelaBaselineValue $sizes[0] $invalid } 'Invalid Size'
    }
    Assert-WelaBaselineValue $sizes[0] '102400000'
    Assert-WelaBaselineValue $sizes[0] '1052672'
    $t = $all | Where-Object Name -eq 'AuditFilter'
    Refused { Assert-WelaBaselineValue $t 'Other:5' } 'Invalid Value'
    Refused { Assert-WelaBaselineValue $t 'DWord:1/anything' } 'Invalid Value'
    foreach ($s in 'Absent','DWord:-1','QWord:4294967296','String:','String:*','ExpandString:%PROGRAMDATA%:x') {
        Assert-WelaBaselineValue $t $s
    }
    # Check native arguments without starting the utilities.
    $calls = [Collections.Generic.List[string]]::new()
    function Invoke-WelaBaselineTool($Name,$Arguments) { $calls.Add("$Name $($Arguments -join ' ')") }
    $audit = @(Get-WelaBaselineAuditTargets)[0]
    foreach ($mask in 0,1,2,3) { Set-WelaBaselineValue $audit "$mask" }
    Assert ($calls[0] -match '/success:disable /failure:disable$') 'Policy with neither bit.'
    Assert ($calls[1] -match '/success:enable /failure:disable$') 'Success bit only.'
    Assert ($calls[2] -match '/success:disable /failure:enable$') 'Failure bit only.'
    Assert ($calls[3] -match '/success:enable /failure:enable$') 'Both bits.'
    Refused { Set-WelaBaselineValue $audit '4' } 'Invalid Policy'
    $enabled = @($all | Where-Object Kind -eq Enabled)[0]
    Set-WelaBaselineValue $enabled 'False'
    Set-WelaBaselineValue $sizes[0] '1048576'
    Assert ($calls[4] -eq "wevtutil.exe sl $($enabled.Name) /e:false" -and $calls[5] -eq 'wevtutil.exe sl Security /ms:1048576') 'Use exact log settings.'
    Refused { Set-WelaBaselineValue $enabled 'default' } 'Invalid Enabled'
    Set-WelaBaselineValue $sizes[0] '1052672'
    Assert ($calls[6] -eq 'wevtutil.exe sl Security /ms:1052672') 'Restore a native size including the log header without rounding.'
    Set-WelaBaselineValue $sizes[0] '102400000'
    Assert ($calls[7] -eq 'wevtutil.exe sl Security /ms:102400000') 'Preserve the actual byte count for a non-aligned channel.'
    Assert ($calls.Count -eq 8) 'No native calls with invalid inputs.'
}

& {
    # A partial registry snapshot must remain usable if the same domain
    # probes are still unavailable. A recorded role is always checked.
    function Get-WelaDomainNtlmState { @{ Applicable=$true; Readable=$false } }
    function Test-Path { throw 'Cannot query NTDS' }
    function Get-WelaBaselineCA { throw 'Cannot query CA' }
    function Get-WelaBaselineValue($Target) { 'Absent' }
    $omissions = @{ Unsupported=0; Failed=0 }
    $plan = @(Get-WelaBaselinePlan Registry,ADCS -Snapshot -Omissions $omissions 6>$null)
    Assert ($plan.Count -eq 6 -and $omissions.Failed -eq 3) 'Each unreadable role is counted and unrelated registry settings remain available.'
    $row = [pscustomobject]@{ Group='Registry'; Before='DWord:0'; Key=$plan[0].Target.Key }
    function Read-WelaProtectedBackupFile { [pscustomobject]@{ Id='test'; Kind='Snapshot'; Items=@($row) } }
    $rollback = @(Get-WelaBaselineRestorePlan test Registry 6>$null)
    Assert ($rollback.Count -eq 1 -and $rollback[0].Target.Key -ceq $row.Key) 'A skipped role cannot block unrelated registry restore.'
    $row.Key = 'Value|SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|AuditNTLMInDomain'
    Refused { Get-WelaBaselineRestorePlan test Registry } 'Cannot read the domain NTLM policy'
    $row.Key = 'Value|SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics|15 Field Engineering'
    Refused { Get-WelaBaselineRestorePlan test Registry } 'Cannot check the NTDS role'
}

& {
    # Re-check roles immediately before a registry write. No Windows
    # service, domain, CA or registry is accessed by these fixtures.
    $ca = New-WelaBaselineRegistryTarget 'SYSTEM\WelaTest\CA' AuditFilter 'DWord:127' ADCS
    $dc = New-WelaBaselineRegistryTarget 'SYSTEM\WelaTest\Netlogon' AuditNTLMInDomain 'DWord:7'
    $ldap = New-WelaBaselineRegistryTarget 'SYSTEM\WelaTest\NTDS' '15 Field Engineering' 'DWord:5'
    $role = @{ Active=$ca.Path; Status='Running'; Restarts=0; StopOnRestart=$false; IsDC=$true; Readable=$true; Writes=@() }
    function Get-WelaBaselineCA { $role.Active }
    function Get-Service($Name) {
        if ($Name -ne 'CertSvc') { throw 'Unexpected service query' }
        @{ Status=$role.Status }
    }
    function Restart-Service($Name) {
        if ($Name -ne 'CertSvc') { throw 'Unexpected restart' }
        $role.Restarts++
        if ($role.StopOnRestart) { $role.Status = 'Stopped' }
    }
    function Write-WelaBaselineRegistryValue($Target,$Value) { $role.Writes += "$($Target.Name)=$Value" }
    function Get-WelaDomainNtlmState { @{ Applicable=$role.IsDC; Readable=$role.Readable } }
    function Test-Path { $role.IsDC }
    Set-WelaBaselineValue $ca 'DWord:127'
    Assert ($role.Restarts -eq 1 -and $role.Writes[0] -eq 'AuditFilter=DWord:127') 'Restart a running CA after changing its filter.'
    $role.Status = 'Stopped'
    Set-WelaBaselineValue $ca 'Absent'
    Assert ($role.Restarts -eq 1 -and $role.Writes[1] -eq 'AuditFilter=Absent') 'Restoring a stopped CA must not start it.'
    $role.Status = 'StartPending'
    Refused { Set-WelaBaselineValue $ca 'DWord:1' } 'stabilizes'
    $role.Status = 'Running'
    $role.Active = 'SYSTEM\WelaTest\Other'
    Refused { Set-WelaBaselineValue $ca 'DWord:1' } 'active CA changed'
    $role.Active = $null
    Refused { Set-WelaBaselineValue $ca 'DWord:1' } 'active CA changed'
    Assert ($role.Restarts -eq 1 -and $role.Writes.Count -eq 2) 'Do not write or restart a missing, replaced or transitioning CA.'
    $role.Active = $ca.Path
    $role.StopOnRestart = $true
    Refused { Set-WelaBaselineValue $ca 'DWord:3' } 'did not restart'
    Set-WelaBaselineValue $dc 'DWord:2'
    Set-WelaBaselineValue $ldap 'Absent'
    Assert ($role.Writes[3] -ceq 'AuditNTLMInDomain=DWord:2' -and $role.Writes[4] -ceq '15 Field Engineering=Absent') 'Restore the confirmed domain settings exactly.'
    $role.Readable = $false
    Refused { Set-WelaBaselineValue $dc 'DWord:2' } 'Cannot confirm domain controller'
    $role.IsDC = $false
    $role.Readable = $true
    Refused { Set-WelaBaselineValue $dc 'Absent' } 'Cannot confirm domain controller'
    Refused { Set-WelaBaselineValue $ldap 'Absent' } 'NTDS is no longer present'
    Assert ($role.Writes.Count -eq 5) 'No writes to inaccessible or retired domain settings.'
}

& {
    # An ordinary child process is portable and cannot access audit settings.
    $engine = (Get-Process -Id $PID).Path
    function Get-Command { $engine }
    $PSNativeCommandUseErrorActionPreference = $true
    Invoke-WelaBaselineTool wevtutil.exe @('-NoProfile','-NonInteractive','-Command','exit 0')
    Refused { Invoke-WelaBaselineTool auditpol.exe @('-NoProfile','-NonInteractive','-Command','[Console]::Error.WriteLine("fixture error"); exit 9') } 'exit 9.*fixture error'
    Assert ($ErrorActionPreference -eq 'Stop' -and $PSNativeCommandUseErrorActionPreference) 'Native stderr does not change caller preferences.'
    $global:LASTEXITCODE = 0
}

& {
    $disk = @{}
    $state = @{ Settings=@{}; Saves=0; Writes=@(); Reply=''; FailSave=''; FailWrite=''; Silent=''; Crash=$false }
    $size = @(Get-WelaBaselineLogTargets)[0]
    $flag = @(Get-WelaBaselineLogTargets | Where-Object Kind -eq Enabled)[0]
    $reg = New-WelaBaselineRegistryTarget 'SOFTWARE\WelaTest' '*' 'String:*'
    $audit = @(Get-WelaBaselineAuditTargets)[0]
    $ca = New-WelaBaselineRegistryTarget 'SYSTEM\WelaTest\CA' AuditFilter 'DWord:127' ADCS
    $targets = @($size, $flag, $reg, $audit, $ca)
    function Get-WelaBaselineTargets($Control) {
        if ($state.BlockCA -and $Control -contains 'ADCS') { throw 'Cannot query unavailable CA' }
        $targets | Where-Object { $Control -contains $_.Group }
    }
    function Get-WelaBaselineValue($Target) {
        if ($state.Unsupported -eq $Target.Key) { throw [NotSupportedException]::new('Unsupported MultiString value.') }
        if ($state.Unreadable -eq $Target.Key) { throw 'Access denied.' }
        $state.Settings[$Target.Key]
    }
    function Set-WelaBaselineValue($Target,$Value) {
        if (-not $disk.ContainsKey("$($state.Last).before")) { throw 'Missing original' }
        $state.Writes += $Target.Key
        if ($state.FailWrite -eq $Target.Key) { throw 'Native write failed' }
        if ($state.Silent -ne $Target.Key) { $state.Settings[$Target.Key] = $Value }
    }
    function Write-WelaProtectedBackupFile($Id,$Stage,$Data,[switch]$Baseline) {
        if (-not $Baseline -or $disk.ContainsKey("$Id.$Stage")) { throw 'Wrong backup location or duplicate' }
        if ($state.FailSave -eq $Stage) { throw 'Disk full' }
        $disk["$Id.$Stage"] = ConvertTo-Json -InputObject $Data -Depth 8 -Compress
        if ($Stage -eq 'before') { $state.Saves++; $state.Last = $Id }
    }
    function Read-WelaProtectedBackupFile($Id,$Stage,[switch]$Baseline) {
        if (-not $Baseline) { throw 'Wrong backup namespace' }
        if ($disk.ContainsKey("$Id.$Stage")) { ConvertFrom-Json -InputObject $disk["$Id.$Stage"] }
    }
    function Read-Host {
        if ($state.Mutate) { $state.Settings[$audit.Key] = '0' }
        $state.Reply
    }
    function Reset-HostFixture {
        $state.Unsupported=''; $state.Unreadable=''
        $state.Settings = @{ $size.Key='2097152'; $flag.Key='False'; $reg.Key='Absent'; $audit.Key='2'; $ca.Key='DWord:0' }
        $state.Writes=@(); $state.Saves=0; $state.FailSave=''; $state.FailWrite=''; $state.Silent=''; $state.Mutate=$false; $state.Reply=''; $state.BlockCA=$false
    }
    Reset-HostFixture
    ConfigureAuditSettings -Action Backup 6>$null
    $snapshot = $state.Last
    Assert ($snapshot -cmatch $WelaConfigBackupPattern -and $snapshot -cnotmatch $WelaSaclBackupPattern -and $snapshot -cnotmatch $WelaIisBackupPattern) 'Unique namespace.'
    Assert (-not $state.Writes.Count -and $state.Saves -eq 1 -and $disk.Count -eq 1) 'Backup only saves a snapshot.'
    $state.Reply='n'
    ConfigureAuditSettings 6>$null
    Assert (-not $state.Writes.Count -and $state.Saves -eq 1) 'All changes declined create no automatic backup.'
    $state.Reply=''
    ConfigureAuditSettings -Auto 6>$null
    $first = $state.Last
    Assert ($state.Writes.Count -eq 5 -and $state.Saves -eq 2) 'Automatic backup before all writes.'
    ConfigureAuditSettings -Auto 6>$null
    Assert ($state.Writes.Count -eq 5 -and $state.Saves -eq 2) 'Repeat is idempotent.'
    ConfigureAuditSettings Restore $first 6>$null
    Assert ($state.Writes.Count -eq 5 -and $state.Saves -eq 2) 'Enter cancels restore.'
    $state.Writes=@()
    $state.Settings[$audit.Key]='1'
    Refused { ConfigureAuditSettings Restore $first -Auto } 'later change'
    Assert (-not $state.Writes.Count -and $state.Saves -eq 2) 'A conflict blocks all selected writes.'
    ConfigureAuditSettings Restore $first -Control Registry,EventLogs -Auto 6>$null
    Assert ($state.Settings[$audit.Key] -eq '1' -and $state.Settings[$reg.Key] -eq 'Absent') 'Partial rollback skips unrelated controls.'
    Assert (($state.Writes -join ',') -eq (@($reg.Key,$flag.Key,$size.Key) -join ',')) 'Reversed order disables the log before shrinking it.'
    $reverse = $state.Last
    ConfigureAuditSettings Restore $reverse -Auto 6>$null
    Assert ($state.Settings[$reg.Key] -ceq 'String:*' -and $state.Settings[$flag.Key] -ceq 'True') 'A restore can itself be undone.'
    ConfigureAuditSettings Restore $snapshot -Auto 6>$null
    Assert ($state.Settings[$audit.Key] -eq '2' -and $state.Settings[$ca.Key] -ceq 'DWord:0') 'A manual snapshot intentionally restores later edits.'
    $saves = $state.Saves
    ConfigureAuditSettings Restore $snapshot -Auto 6>$null
    Assert ($state.Saves -eq $saves) 'Repeating a restore creates no backup.'
    Reset-HostFixture
    ConfigureAuditSettings -Control ADCS -Auto 6>$null
    $only = $state.Last
    Assert ($state.Writes.Count -eq 1 -and $state.Writes[0] -ceq $ca.Key) 'Exactly one setting for the active CA.'
    Refused { ConfigureAuditSettings Restore $only -Control Registry -Auto } 'no settings'
    ConfigureAuditSettings Restore $only -Auto 6>$null
    Assert ($state.Writes.Count -eq 2 -and $state.Settings[$ca.Key] -ceq 'DWord:0') 'A single-item plan and receipt survive serialization.'
    Reset-HostFixture
    $state.Settings[$size.Key]='2147483648'
    $state.Settings[$flag.Key]=$null
    ConfigureAuditSettings -Control EventLogs -Auto 6>$null
    Assert (-not $state.Writes.Count -and -not $state.Saves) 'Larger logs and absent channels are untouched.'
    Reset-HostFixture
    $state.Settings[$size.Key]='102400000'
    ConfigureAuditSettings -Action Backup 6>$null
    $manual = Read-WelaProtectedBackupFile $state.Last before -Baseline
    Assert ($manual.Items[0].Before -ceq '102400000') 'A non-aligned size cannot block a manual snapshot.'
    ConfigureAuditSettings -Auto 6>$null
    $automatic = $state.Last
    Assert ($state.Writes.Count -eq 5) 'A non-aligned size cannot block configuration.'
    $previous = $size.Desired
    $size.Desired = '2147483648'
    $state.Settings[$size.Key] = $size.Desired
    Refused { ConfigureAuditSettings Restore $automatic -Auto } 'later change'
    Assert ($state.Writes.Count -eq 5) 'A later recommendation cannot authorize overwriting a conflicting live setting.'
    $state.Settings[$size.Key] = $previous
    ConfigureAuditSettings Restore $automatic -Auto 6>$null
    Assert ($state.Settings[$size.Key] -ceq '102400000') 'Rollback uses the value written by the original release.'
    $size.Desired = $previous
    Reset-HostFixture
    $state.Unsupported = $reg.Key
    ConfigureAuditSettings -Action Backup 6>$null
    $supported = Read-WelaProtectedBackupFile $state.Last before -Baseline
    Assert ($supported.Items.Count -eq 4 -and $supported.Omitted -eq 1 -and $supported.Items.Key -notcontains $reg.Key) 'A snapshot lists omissions without inventing original registry data.'
    ConfigureAuditSettings -Auto 6>$null
    Assert ($state.Writes.Count -eq 4 -and $state.Writes -notcontains $reg.Key) 'A value with an unsupported registry type is never modified.'
    ConfigureAuditSettings Restore $state.Last -Auto 6>$null
    Assert ($state.Writes.Count -eq 8 -and $state.Writes -notcontains $reg.Key) 'Only supported settings are restored.'
    Reset-HostFixture
    $state.Unreadable = $audit.Key
    Refused { ConfigureAuditSettings -Action Backup } 'Backup incomplete'
    Assert ($state.Saves -eq 1 -and $state.Writes.Count -eq 0) 'Unreadable input is reported after saving all accessible settings.'
    Refused { ConfigureAuditSettings -Auto } 'Configure incomplete'
    Assert ($state.Writes.Count -eq 4 -and $state.Writes -notcontains $audit.Key) 'Other targets complete and the caller sees the read failure.'
    $state.Unreadable = $reg.Key
    Refused { ConfigureAuditSettings Restore $state.Last -Auto } 'Access denied'
    Assert ($state.Writes.Count -eq 4) 'A newly unreadable target still blocks a restore before any writes.'
    Reset-HostFixture
    $state.FailSave='before'
    Refused { ConfigureAuditSettings -Auto } 'Disk full'
    Assert (-not $state.Writes.Count) 'Failure writing the verified backup stops all writes.'
    Reset-HostFixture
    $state.FailWrite=$reg.Key
    Refused { ConfigureAuditSettings -Auto } 'Native write failed'
    $partial = $state.Last
    Assert ($state.Writes.Count -eq 3) 'A failed write stops later changes.'
    $state.FailWrite=''
    $state.Settings[$audit.Key]='3'
    $state.BlockCA=$true
    ConfigureAuditSettings Restore $partial -Control ADCS -Auto 6>$null
    Assert ($state.Writes.Count -eq 3 -and $state.Last -ceq $partial) 'An unattempted group needs neither a role lookup nor a restore.'
    ConfigureAuditSettings Restore $partial -Auto 6>$null
    Assert ($state.Settings[$audit.Key] -eq '3' -and $state.Settings[$flag.Key] -eq 'False') 'Unattempted changes are excluded even when another writer set the same value.'
    Reset-HostFixture
    $state.Silent=$flag.Key
    Refused { ConfigureAuditSettings -Auto } 'Unexpected After state'
    Assert ($state.Writes.Count -eq 2) 'Read-back catches a silently ignored write.'
    Reset-HostFixture
    $state.FailSave='after'
    Refused { ConfigureAuditSettings -Auto } 'Disk full'
    $interrupted = $state.Last
    $state.FailSave=''
    Refused { ConfigureAuditSettings Restore $interrupted -Auto } 'interactive'
    $state.Reply='y'
    $state.Mutate=$true
    $state.Writes=@()
    Refused { ConfigureAuditSettings Restore $interrupted } 'Unexpected Before state'
    Assert (-not $state.Writes.Count) 'Changes during confirmation are caught before writes.'
    $state.Mutate=$false
    $state.Settings[$audit.Key]='3'
    ConfigureAuditSettings Restore $interrupted 6>$null
    Assert ($state.Writes.Count -eq 5) 'Interactive recovery is available after interruption.'
    Reset-HostFixture
    $disk["$snapshot.before"] = $disk["$snapshot.before"].Replace('SOFTWARE\\WelaTest','SOFTWARE\\Other')
    Refused { ConfigureAuditSettings Restore $snapshot -Auto } 'Cannot match'
    Assert (-not $state.Writes.Count) 'Stored paths do not authorize elevated writes.'
}
Write-Host "PASS: $script:count baseline backup assertions."
