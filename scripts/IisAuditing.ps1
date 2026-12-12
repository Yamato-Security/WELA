# Telemetry for NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) detections:
# the Hayabusa Security-log rules that need File System/Registry auditing with targeted
# SACLs, and the Kumade sigma-scan rules that read IIS W3C log fields. Compatible with
# Windows PowerShell 5.1. Audit and Plan are read-only.

$script:WelaIisFileSystemGuid = '0cce921d-69ae-11d9-bed3-505054503030'
$script:WelaIisRegistryGuid = '0cce921e-69ae-11d9-bed3-505054503030'
$script:WelaIisEveryone = 'S-1-1-0'
# Fields Kumade's IIS log parser reads for these rules: c-uri is cs-uri-stem plus
# cs-uri-query, IIS2Bleed rules match sc-status/sc-substatus/sc-win32-status and the
# correlation groups by c-ip within a time window.
$script:WelaIisW3cFields = @('Date', 'Time', 'ClientIP', 'UriStem', 'UriQuery', 'HttpStatus', 'HttpSubStatus', 'Win32Status')
$script:WelaIisRules = @(
    [pscustomobject]@{Id = '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5'; Title = 'IIS Worker Reading ASP.NET Web Administration Page From WinSxS'; Cve = 'CVE-2026-142748'; Source = 'Hayabusa (hayabusa/temp/builtin, SigmaHQ #6747)'; Needs = 'FileSystem'}
    [pscustomobject]@{Id = '8a02565f-8de3-49f1-a0cf-9e10a797632e'; Title = 'ASP.NET Auto-Generated Machine Key Registry Access'; Cve = 'CVE-2026-142748'; Source = 'Hayabusa (hayabusa/temp/builtin, SigmaHQ #6750)'; Needs = 'Registry'}
    [pscustomobject]@{Id = 'kumade-sigma-scan-nemesiis'; Title = 'NemesIIS request rules'; Cve = 'CVE-2026-142748'; Source = 'Kumade sigma-scan'; Needs = 'W3c'; Fields = @('Date', 'Time', 'UriStem', 'UriQuery')}
    [pscustomobject]@{Id = 'kumade-sigma-scan-iis2bleed'; Title = 'IIS2Bleed request rules and correlation'; Cve = 'CVE-2026-145705'; Source = 'Kumade sigma-scan'; Needs = 'W3c'; Fields = @('Date', 'Time', 'ClientIP', 'UriStem', 'HttpStatus', 'HttpSubStatus', 'Win32Status')}
)

function Get-WelaIisHost {
    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell on Windows.' }
    $os = Get-CimInstance Win32_OperatingSystem -Property BuildNumber, ProductType -ErrorAction Stop
    [pscustomobject][ordered]@{Build = [int]$os.BuildNumber; ProductType = [int]$os.ProductType; Is64BitOperatingSystem = [Environment]::Is64BitOperatingSystem}
}

# --- Targeted SACLs --------------------------------------------------------------------

function Get-WelaIisAutoGenKeyPaths {
    # ASP.NET keeps auto-generated machine keys below AutoGenKeys of each installed
    # runtime version. Existing keys only: a missing key is never created.
    $roots = @('SOFTWARE\Microsoft\ASP.NET')
    if ([Environment]::Is64BitOperatingSystem) { $roots += 'SOFTWARE\WOW6432Node\Microsoft\ASP.NET' }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        foreach ($root in $roots) {
            $key = $base.OpenSubKey($root)
            if (-not $key) { continue }
            try {
                $versions = @($key.GetSubKeyNames() | Sort-Object)
                if ($versions.Count -gt 64) { throw "More than 64 ASP.NET versions below HKLM\$root." }
                foreach ($version in $versions) {
                    $child = $key.OpenSubKey($version)
                    if (-not $child) { continue }
                    try {
                        $name = @($child.GetSubKeyNames() | Where-Object { $_ -ieq 'AutoGenKeys' }) | Select-Object -First 1
                        if ($name) { "HKEY_LOCAL_MACHINE\$root\$version\$name" }
                    } finally { $child.Dispose() }
                }
            } finally { $key.Dispose() }
        }
    } finally { $base.Dispose() }
}

function Get-WelaIisWebAdminFiles {
    # The legacy ASP.NET Web Administration default.aspx files in the component store.
    # Published NemesIIS chains compile one of them as a carrier.
    $store = Join-Path $env:SystemRoot 'WinSxS'
    $directories = @([IO.Directory]::EnumerateDirectories($store, '*aspnet_webadmin*') | Sort-Object)
    if ($directories.Count -gt 256) { throw 'More than 256 aspnet_webadmin component directories.' }
    foreach ($directory in $directories) {
        if (([IO.File]::GetAttributes($directory) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        $file = Join-Path $directory 'default.aspx'
        if ([IO.File]::Exists($file) -and ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $file }
    }
}

function Get-WelaIisSaclTargets {
    $targets = @()
    foreach ($path in @(Get-WelaIisAutoGenKeyPaths)) {
        # KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, success, inherited by subkeys.
        $targets += [pscustomobject][ordered]@{Kind = 'Registry'; Path = $path; Rule = '8a02565f-8de3-49f1-a0cf-9e10a797632e'; Mask = 9; Flags = 66; Rights = 'QueryValues, EnumerateSubKeys'; Inheritance = 'This key and subkeys'}
    }
    foreach ($path in @(Get-WelaIisWebAdminFiles)) {
        # FILE_READ_DATA, success.
        $targets += [pscustomobject][ordered]@{Kind = 'FileSystem'; Path = $path; Rule = '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5'; Mask = 1; Flags = 64; Rights = 'ReadData'; Inheritance = 'This file only'}
    }
    return $targets
}

function ConvertTo-WelaIisSaclSnapshot {
    param($Native)
    [pscustomobject][ordered]@{
        Identity = $Native.Identity; DescriptorBase64 = $Native.DescriptorBase64
        Aces = @($Native.Aces | ForEach-Object { [pscustomobject][ordered]@{Sid = $_.Sid; Mask = $_.Mask; Flags = $_.Flags; Ordinary = $_.Ordinary; Binary = $_.Binary} })
    }
}

function Read-WelaIisSacl {
    param($Target)
    Initialize-WelaSelectedSaclNative
    $privilege = New-Object Wela.SelectedSacl.Privilege
    try {
        $object = New-Object Wela.SelectedSacl.Target -ArgumentList $Target.Kind, $Target.Path
        try { ConvertTo-WelaIisSaclSnapshot $object.Read() } finally { $object.Dispose() }
    } finally { $privilege.Dispose() }
}

function Add-WelaIisSacl {
    param($Target, $Snapshot)
    Initialize-WelaSelectedSaclNative
    $privilege = New-Object Wela.SelectedSacl.Privilege
    try {
        $object = New-Object Wela.SelectedSacl.Target -ArgumentList $Target.Kind, $Target.Path
        # The native writer rereads the handle, refuses a changed identity or descriptor
        # and sets only the SACL, appending one ordinary audit ACE.
        try { ConvertTo-WelaIisSaclSnapshot $object.Add($Snapshot.Identity, $Snapshot.DescriptorBase64, $script:WelaIisEveryone, $Target.Mask, $Target.Flags) } finally { $object.Dispose() }
    } finally { $privilege.Dispose() }
}

function Test-WelaIisSaclCompliant {
    param($Snapshot, $Target)
    # An explicit (not inherited) Everyone audit ACE with success, the required
    # inheritance and all required rights. Failure-only entries do not count.
    foreach ($ace in @($Snapshot.Aces)) {
        if (-not $ace.Ordinary -or $ace.Sid -cne $script:WelaIisEveryone) { continue }
        # Inherited (0x10) and inherit-only (0x08) entries do not audit this object itself.
        if (($ace.Flags -band 0x18) -ne 0 -or ($ace.Flags -band 0x40) -eq 0) { continue }
        if (($ace.Flags -band ($Target.Flags -band 3)) -ne ($Target.Flags -band 3)) { continue }
        if (($ace.Mask -band $Target.Mask) -eq $Target.Mask) { return $true }
    }
    return $false
}

# --- IIS W3C logging -------------------------------------------------------------------

function Get-WelaIisAppcmdPath {
    $path = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    return $null
}

function Invoke-WelaIisAppcmd {
    param([string[]]$Arguments)
    $appcmd = Get-WelaIisAppcmdPath
    if (-not $appcmd) { throw 'IIS appcmd.exe is not installed.' }
    (Invoke-WelaNative -FilePath $appcmd -Arguments $Arguments).Diagnostic
}

function Read-WelaIisAppcmdXml {
    param([string[]]$Arguments)
    $text = Invoke-WelaIisAppcmd -Arguments ($Arguments + '/xml')
    $start = $text.IndexOf('<')
    if ($start -lt 0) { throw "appcmd returned no XML: $text" }
    $xml = New-Object Xml.XmlDocument
    $xml.XmlResolver = $null
    $xml.LoadXml($text.Substring($start))
    return $xml
}

function ConvertTo-WelaIisFlagList {
    param([string]$Value)
    @(([string]$Value) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-WelaIisLogFileState {
    param($Element, $Fallback)
    $read = {
        param($name)
        if ($Element -and $Element.HasAttribute($name)) { return $Element.GetAttribute($name) }
        if ($Fallback) { return $Fallback.$name }
        return $null
    }
    [pscustomobject][ordered]@{
        logFormat = & $read 'logFormat'; enabled = & $read 'enabled'
        logTargetW3C = & $read 'logTargetW3C'; logExtFileFlags = & $read 'logExtFileFlags'
    }
}

function Get-WelaIisLogFileMissing {
    param($LogFile, [string[]]$Fields = $script:WelaIisW3cFields)
    $missing = @()
    if ([string]$LogFile.logFormat -ne 'W3C') { $missing += 'logFormat=W3C' }
    if ([string]$LogFile.enabled -ne 'true') { $missing += 'enabled=true' }
    # IIS 8.0 and earlier have no logTargetW3C attribute and always write files.
    if ($LogFile.logTargetW3C -and (ConvertTo-WelaIisFlagList $LogFile.logTargetW3C) -notcontains 'File') { $missing += 'logTargetW3C includes File' }
    $flags = ConvertTo-WelaIisFlagList $LogFile.logExtFileFlags
    foreach ($field in $Fields) { if ($flags -notcontains $field) { $missing += $field } }
    return $missing
}

function Get-WelaIisLoggingState {
    if (-not (Get-WelaIisAppcmdPath)) { return [pscustomobject][ordered]@{Installed = $false} }
    $log = (Read-WelaIisAppcmdXml @('list', 'config', '-section:system.applicationHost/log', '/config:*')).SelectSingleNode('//*[@centralLogFileMode]')
    if (-not $log) { throw 'appcmd did not report system.applicationHost/log.' }
    $centralW3c = $log.SelectSingleNode('centralW3CLogFile')
    # Explicit site values override siteDefaults; /config:* resolves the defaults.
    $defaults = (Read-WelaIisAppcmdXml @('list', 'config', '-section:system.applicationHost/sites', '/config:*')).SelectSingleNode('//siteDefaults/logFile')
    if (-not $defaults) { throw 'appcmd did not report siteDefaults/logFile.' }
    $siteDefaults = Get-WelaIisLogFileState $defaults $null
    $sitesXml = Read-WelaIisAppcmdXml @('list', 'config', '-section:system.applicationHost/sites')
    $sites = @(foreach ($site in @($sitesXml.SelectNodes('//site'))) {
        $element = $site.SelectSingleNode('logFile')
        [pscustomobject][ordered]@{
            Name = $site.GetAttribute('name')
            Explicit = @(if ($element) { foreach ($a in @($element.Attributes)) { $a.Name } })
            LogFile = Get-WelaIisLogFileState $element $siteDefaults
        }
    })
    if ($sites.Count -gt 256) { throw 'More than 256 IIS sites.' }
    $server = (Read-WelaIisAppcmdXml @('list', 'config', '-section:system.webServer/httpLogging', '/config:*')).SelectSingleNode('//*[@dontLog]')
    if (-not $server) { throw 'appcmd did not report system.webServer/httpLogging.' }
    # The HTTP Logging role service registers HttpLoggingModule; without it IIS writes no
    # site logs whatever the logFile settings say.
    $module = [pscustomobject][ordered]@{
        Installed = [bool](Read-WelaIisAppcmdXml @('list', 'config', '-section:system.webServer/globalModules', '/config:*')).SelectSingleNode("//add[@name='HttpLoggingModule']")
        Enabled = [bool](Read-WelaIisAppcmdXml @('list', 'config', '-section:system.webServer/modules', '/config:*')).SelectSingleNode("//add[@name='HttpLoggingModule']")
    }
    $apps = @((Read-WelaIisAppcmdXml @('list', 'app')).SelectNodes('//APP') | ForEach-Object { $_.GetAttribute('APP.NAME') } | Sort-Object)
    if ($apps.Count -gt 512) { throw 'More than 512 IIS applications.' }
    $httpLogging = @([pscustomobject][ordered]@{Path = ''; dontLog = $server.GetAttribute('dontLog'); selectiveLogging = $server.GetAttribute('selectiveLogging')})
    foreach ($app in $apps) {
        $node = (Read-WelaIisAppcmdXml @('list', 'config', $app, '-section:system.webServer/httpLogging', '/config:*')).SelectSingleNode('//*[@dontLog]')
        if (-not $node) { throw "appcmd did not report httpLogging for $app." }
        $httpLogging += [pscustomobject][ordered]@{Path = $app; dontLog = $node.GetAttribute('dontLog'); selectiveLogging = $node.GetAttribute('selectiveLogging')}
    }
    [pscustomobject][ordered]@{
        Installed = $true; CentralLogFileMode = $log.GetAttribute('centralLogFileMode')
        CentralW3C = Get-WelaIisLogFileState $centralW3c ([pscustomobject]@{logFormat = 'W3C'; enabled = $null; logTargetW3C = $null; logExtFileFlags = $null})
        SiteDefaults = $siteDefaults; Sites = $sites; HttpLogging = $httpLogging; LoggingModule = $module
    }
}

function Test-WelaIisHttpLogging {
    param($Entry)
    ([string]$Entry.dontLog -eq 'false') -and ([string]$Entry.selectiveLogging -eq 'LogAll')
}

# --- Plan ------------------------------------------------------------------------------

function Get-WelaIisAuditPolicyState {
    try {
        $precedence = Get-WelaRegistryState -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy
        $fs = Get-WelaAuditPolicyMask -Guid $script:WelaIisFileSystemGuid
        $reg = Get-WelaAuditPolicyMask -Guid $script:WelaIisRegistryGuid
        $precedenceState = if (-not $precedence.ValueExists) { 'NotConfigured' } elseif ($precedence.Type -ne 'DWord' -or $precedence.Value -notin @(0, 1)) { 'Unknown' } elseif ($precedence.Value -eq 1) { 'Enabled' } else { 'Disabled' }
        [pscustomobject][ordered]@{
            Precedence = [pscustomobject][ordered]@{State = $precedenceState; Registry = $precedence}
            FileSystem = [pscustomobject][ordered]@{Mask = $fs; State = $(if ($fs -band 1) { 'SuccessEnabled' } else { 'SuccessMissing' })}
            Registry = [pscustomobject][ordered]@{Mask = $reg; State = $(if ($reg -band 1) { 'SuccessEnabled' } else { 'SuccessMissing' })}
            Diagnostic = 'Subcategory policy needs SCENoApplyLegacyAuditPolicy=1 so that legacy category policy cannot override it.'
        }
    } catch { [pscustomobject][ordered]@{Precedence = $null; FileSystem = $null; Registry = $null; Diagnostic = $_.ToString()} }
}

function Get-WelaIisSaclPlan {
    # Both rules need an IIS worker or an ASP.NET application. The WinSxS files exist on
    # every host with .NET Framework 4, so hosts without IIS are left unchanged.
    if (-not (Get-WelaIisAppcmdPath)) { return [pscustomobject][ordered]@{Status = 'NotInstalled'; Targets = @(); Diagnostic = 'IIS is not installed; no SACL is planned.'} }
    try { $targets = @(Get-WelaIisSaclTargets) } catch { return [pscustomobject][ordered]@{Status = 'Unknown'; Targets = @(); Diagnostic = $_.ToString()} }
    $rows = @(foreach ($target in $targets) {
        $row = [pscustomobject][ordered]@{Kind = $target.Kind; Path = $target.Path; Rule = $target.Rule; Rights = $target.Rights; Inheritance = $target.Inheritance; Status = 'Unknown'; Diagnostic = ''}
        try {
            $snapshot = Read-WelaIisSacl $target
            $row.Status = $(if (Test-WelaIisSaclCompliant $snapshot $target) { 'AlreadyCompliant' } else { 'ChangeRequired' })
        } catch { $row.Diagnostic = "SACL read failed (an elevated administrator with SeSecurityPrivilege is required): $_" }
        $row
    })
    [pscustomobject][ordered]@{Status = $(if (@($rows | Where-Object Status -eq 'Unknown').Count) { 'Unknown' } else { 'Read' }); Targets = $rows; Diagnostic = 'Absent keys and files are not created. AutoGenKeys exists only where ASP.NET is installed.'}
}

function Get-WelaIisW3cPlan {
    try { $state = Get-WelaIisLoggingState } catch { return [pscustomobject][ordered]@{Status = 'Unknown'; State = $null; Scopes = @(); Diagnostic = $_.ToString()} }
    if (-not $state.Installed) { return [pscustomobject][ordered]@{Status = 'NotInstalled'; State = $state; Scopes = @(); Diagnostic = 'IIS is not installed.'} }
    $scopes = @()
    if (-not ($state.LoggingModule.Installed -and $state.LoggingModule.Enabled)) {
        $scopes += [pscustomobject][ordered]@{Id = 'IisLogging/Module'; Status = 'Blocked'; Missing = @('HttpLoggingModule'); Diagnostic = "The IIS HTTP Logging role service is not $(if ($state.LoggingModule.Installed) { 'enabled' } else { 'installed' }) (HttpLoggingModule), so IIS writes no W3C logs. Install it deliberately (Install-WindowsFeature Web-Http-Logging, or DISM feature IIS-HttpLogging); WELA does not install Windows features."}
    }
    $mode = [string]$state.CentralLogFileMode
    if ($mode -eq 'CentralBinary') {
        $scopes += [pscustomobject][ordered]@{Id = 'IisLogging/Central'; Status = 'Blocked'; Missing = @('centralLogFileMode=Site or CentralW3C'); Diagnostic = 'Central binary logging writes no W3C text logs. Change centralLogFileMode deliberately; WELA does not change the logging architecture.'}
    } elseif ($mode -eq 'CentralW3C') {
        $missing = @(Get-WelaIisLogFileMissing $state.CentralW3C)
        $scopes += [pscustomobject][ordered]@{Id = 'IisLogging/CentralW3C'; Status = $(if ($missing.Count) { 'ChangeRequired' } else { 'AlreadyCompliant' }); Missing = $missing; Diagnostic = 'One central W3C log for all sites.'}
    } elseif ($mode -eq 'Site') {
        $missing = @(Get-WelaIisLogFileMissing $state.SiteDefaults)
        $scopes += [pscustomobject][ordered]@{Id = 'IisLogging/SiteDefaults'; Status = $(if ($missing.Count) { 'ChangeRequired' } else { 'AlreadyCompliant' }); Missing = $missing; Diagnostic = 'Defaults inherited by sites without explicit values.'}
        foreach ($site in $state.Sites) {
            $missing = @(Get-WelaIisLogFileMissing $site.LogFile)
            $status = if (-not $missing.Count) { 'AlreadyCompliant' } elseif (-not $site.Explicit.Count) { 'FollowsSiteDefaults' } else { 'ChangeRequired' }
            $scopes += [pscustomobject][ordered]@{Id = "IisLogging/Site/$($site.Name)"; Status = $status; Missing = $missing; Diagnostic = $(if ($site.Explicit.Count) { "Explicit site values: $($site.Explicit -join ', ')" } else { 'No explicit site values.' })}
        }
    } else {
        $scopes += [pscustomobject][ordered]@{Id = 'IisLogging/Central'; Status = 'Unknown'; Missing = @(); Diagnostic = "Unknown centralLogFileMode '$mode'."}
    }
    foreach ($entry in $state.HttpLogging) {
        $id = if ($entry.Path) { "IisHttpLogging/App/$($entry.Path)" } else { 'IisHttpLogging/Server' }
        $ok = Test-WelaIisHttpLogging $entry
        $scopes += [pscustomobject][ordered]@{Id = $id; Status = $(if ($ok) { 'AlreadyCompliant' } else { 'ChangeRequired' }); Missing = @(if (-not $ok) { 'dontLog=false, selectiveLogging=LogAll' }); Diagnostic = "dontLog=$($entry.dontLog); selectiveLogging=$($entry.selectiveLogging)"}
    }
    [pscustomobject][ordered]@{Status = $(if (@($scopes | Where-Object Status -in @('Unknown', 'Blocked')).Count) { 'Blocked' } else { 'Read' }); State = $state; Scopes = $scopes; Diagnostic = "Required W3C fields: $($script:WelaIisW3cFields -join ', ')."}
}

function Get-WelaIisRuleReadiness {
    param($AuditPolicy, $Sacl, $W3c)
    foreach ($rule in $script:WelaIisRules) {
        $missing = @(); $state = $null
        if ($rule.Needs -in @('FileSystem', 'Registry')) {
            $area = $AuditPolicy.($rule.Needs)
            if (-not ($AuditPolicy.Precedence -and $AuditPolicy.Precedence.State -eq 'Enabled' -and $area -and $area.State -eq 'SuccessEnabled')) { $missing += "Audit $($rule.Needs) success with typed audit precedence" }
            $targets = @($Sacl.Targets | Where-Object { $_.Rule -eq $rule.Id })
            if ($Sacl.Status -eq 'NotInstalled') { $state = 'NotApplicable' }
            elseif ($Sacl.Status -eq 'Unknown' -and -not $targets.Count) { $missing += "SACL targets unknown: $($Sacl.Diagnostic)" }
            elseif (-not $targets.Count) { $state = 'NotApplicable' }
            foreach ($t in $targets) { if ($t.Status -ne 'AlreadyCompliant') { $missing += "SACL on $($t.Path) ($($t.Status))" } }
        } else {
            if ($W3c.Status -eq 'NotInstalled') { $state = 'NotApplicable' }
            elseif ($W3c.Status -eq 'Unknown') { $missing += "IIS logging state unknown: $($W3c.Diagnostic)" }
            foreach ($scope in @($W3c.Scopes)) {
                if ($scope.Status -in @('AlreadyCompliant', 'FollowsSiteDefaults')) { continue }
                if ($scope.Status -in @('Blocked', 'Unknown')) { $missing += "$($scope.Id): $($scope.Diagnostic)"; continue }
                # A field this rule does not read is not reported against it; other settings always are.
                $relevant = @($scope.Missing | Where-Object { $script:WelaIisW3cFields -notcontains $_ -or $rule.Fields -contains $_ })
                if ($relevant.Count) { $missing += "$($scope.Id): $($relevant -join ', ')" }
            }
        }
        if (-not $state) { $state = $(if ($missing.Count) { 'PrerequisitesMissing' } else { 'PrerequisitesObserved' }) }
        [pscustomobject][ordered]@{Rule = $rule.Title; Id = $rule.Id; Cve = $rule.Cve; Source = $rule.Source; State = $state; Missing = $missing}
    }
}

function Get-WelaIisAuditPlan {
    $hostInfo = $null
    try { $hostInfo = Get-WelaIisHost } catch { return [pscustomobject][ordered]@{Status = 'Unknown'; Host = $null; AuditPolicy = $null; Sacl = $null; W3c = $null; Rules = @(); Diagnostic = $_.ToString()} }
    $policy = Get-WelaIisAuditPolicyState
    $sacl = Get-WelaIisSaclPlan
    $w3c = Get-WelaIisW3cPlan
    $rules = @(Get-WelaIisRuleReadiness $policy $sacl $w3c)
    $unknown = (-not $policy.FileSystem) -or $sacl.Status -eq 'Unknown' -or $w3c.Status -eq 'Unknown'
    $status = if ($unknown) { 'Unknown' } elseif (@($rules | Where-Object State -eq 'PrerequisitesMissing').Count) { 'ChangeRequired' } else { 'AlreadyCompliant' }
    [pscustomobject][ordered]@{Status = $status; Host = $hostInfo; AuditPolicy = $policy; Sacl = $sacl; W3c = $w3c; Rules = $rules; Diagnostic = 'Prerequisites only: no event, log line, forwarding or rule match is generated or verified by this command.'}
}

# --- Configure -------------------------------------------------------------------------

function Get-WelaIisMergedFlags {
    param([string]$Current, [string[]]$Required)
    $flags = @(ConvertTo-WelaIisFlagList $Current)
    foreach ($field in $Required) { if ($flags -notcontains $field) { $flags += $field } }
    return ($flags -join ',')
}

function Backup-WelaIisApplicationHost {
    param($Shared)
    if ($Shared.BackedUp) { return }
    $source = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
    Copy-Item -LiteralPath $source -Destination (Join-Path $Shared.BackupPath 'applicationHost.config') -ErrorAction Stop
    $Shared.BackedUp = $true
}

function Get-WelaIisLogFileArguments {
    param([string]$Prefix, $LogFile)
    $arguments = @()
    if ([string]$LogFile.logFormat -ne 'W3C') { $arguments += "/$Prefix.logFormat:W3C" }
    if ([string]$LogFile.enabled -ne 'true') { $arguments += "/$Prefix.enabled:true" }
    if ($LogFile.logTargetW3C -and (ConvertTo-WelaIisFlagList $LogFile.logTargetW3C) -notcontains 'File') { $arguments += "/$Prefix.logTargetW3C:$(Get-WelaIisMergedFlags $LogFile.logTargetW3C @('File'))" }
    $merged = Get-WelaIisMergedFlags $LogFile.logExtFileFlags $script:WelaIisW3cFields
    if ($merged -ne ((ConvertTo-WelaIisFlagList $LogFile.logExtFileFlags) -join ',')) { $arguments += "/$Prefix.logExtFileFlags:$merged" }
    return $arguments
}

function Set-WelaIisW3cControls {
    param($Context, $Plan)
    $shared = @{BackupPath = $Context.BackupPath; BackedUp = $false}
    foreach ($scope in @($Plan.W3c.Scopes)) {
        if ($scope.Status -in @('Blocked', 'Unknown')) {
            $Context.Results.Add([pscustomobject][ordered]@{Id = $scope.Id; Kind = 'IisLogging'; Target = $scope.Id; Desired = 'W3C text log with the required fields'; Before = $scope; After = $null; Status = 'Failed'; Diagnostic = $scope.Diagnostic})
            Write-Host "[Failed] $($scope.Id) $($scope.Diagnostic)" -ForegroundColor Red
            continue
        }
        $state = @{Id = $scope.Id; Shared = $shared; Read = $null}
        $read = {
            param($s)
            $current = Get-WelaIisLoggingState
            if (-not $current.Installed) { throw 'IIS is no longer installed.' }
            if ($s.Id -eq 'IisLogging/CentralW3C') { return [pscustomobject]@{Mode = $current.CentralLogFileMode; LogFile = $current.CentralW3C} }
            if ($s.Id -eq 'IisLogging/SiteDefaults') { return [pscustomobject]@{Mode = $current.CentralLogFileMode; LogFile = $current.SiteDefaults} }
            if ($s.Id -like 'IisLogging/Site/*') {
                $name = $s.Id.Substring('IisLogging/Site/'.Length)
                $site = @($current.Sites | Where-Object { $_.Name -ceq $name })
                if ($site.Count -ne 1) { throw "Site '$name' is no longer unique." }
                return [pscustomobject]@{Mode = $current.CentralLogFileMode; LogFile = $site[0].LogFile; Explicit = $site[0].Explicit}
            }
            $path = if ($s.Id -eq 'IisHttpLogging/Server') { '' } else { $s.Id.Substring('IisHttpLogging/App/'.Length) }
            $entry = @($current.HttpLogging | Where-Object { $_.Path -ceq $path })
            if ($entry.Count -ne 1) { throw "Application '$path' is no longer unique." }
            return [pscustomobject]@{Mode = $current.CentralLogFileMode; HttpLogging = $entry[0]}
        }
        $test = {
            param($value, $s)
            if ($value.PSObject.Properties['HttpLogging']) { return (Test-WelaIisHttpLogging $value.HttpLogging) }
            return (@(Get-WelaIisLogFileMissing $value.LogFile).Count -eq 0)
        }
        $apply = {
            param($s)
            $fresh = & $s.Read $s
            if ($s.Id -like 'IisLogging/*') {
                $expected = if ($s.Id -eq 'IisLogging/CentralW3C') { 'CentralW3C' } else { 'Site' }
                if ($fresh.Mode -ne $expected) { throw "centralLogFileMode changed to '$($fresh.Mode)'; review a new plan." }
            }
            Backup-WelaIisApplicationHost $s.Shared
            if ($s.Id -eq 'IisLogging/CentralW3C') {
                $arguments = @('set', 'config', '-section:system.applicationHost/log') + @(Get-WelaIisLogFileArguments 'centralW3CLogFile' $fresh.LogFile) + '/commit:apphost'
            } elseif ($s.Id -eq 'IisLogging/SiteDefaults') {
                $arguments = @('set', 'config', '-section:system.applicationHost/sites') + @(Get-WelaIisLogFileArguments 'siteDefaults.logFile' $fresh.LogFile) + '/commit:apphost'
            } elseif ($s.Id -like 'IisLogging/Site/*') {
                $arguments = @('set', 'site', $s.Id.Substring('IisLogging/Site/'.Length)) + @(Get-WelaIisLogFileArguments 'logFile' $fresh.LogFile)
            } else {
                $arguments = @('set', 'config')
                if ($fresh.HttpLogging.Path) { $arguments += $fresh.HttpLogging.Path }
                $arguments += @('-section:system.webServer/httpLogging', '/dontLog:false', '/selectiveLogging:LogAll', '/commit:apphost')
            }
            $null = Invoke-WelaIisAppcmd -Arguments $arguments
            "appcmd $($arguments -join ' ')"
        }
        $state.Read = $read
        Invoke-WelaConfigurationControl -Context $Context -Id $scope.Id -Kind IisLogging -Target $scope.Id -Desired @{Fields = $script:WelaIisW3cFields; LogFormat = 'W3C'; Target = 'File'; SelectiveLogging = 'LogAll'} -Read $read -Compliant $test -Apply $apply -CallbackState $state -Description "Add missing IIS logging settings ($(@($scope.Missing) -join ', ')). Existing fields and values are kept; applicationHost.config is copied to the backup first."
    }
}

function Set-WelaIisSaclControls {
    param($Context, $Plan)
    foreach ($row in @($Plan.Sacl.Targets)) {
        $target = [pscustomobject]@{Kind = $row.Kind; Path = $row.Path; Rule = $row.Rule; Mask = $(if ($row.Kind -eq 'Registry') { 9 } else { 1 }); Flags = $(if ($row.Kind -eq 'Registry') { 66 } else { 64 })}
        $state = @{Target = $target; Observed = $null; Rights = $row.Rights}
        $read = { param($s) $snapshot = Read-WelaIisSacl $s.Target; if (-not $s.Observed) { $s.Observed = $snapshot }; $snapshot }
        $test = { param($snapshot, $s) Test-WelaIisSaclCompliant $snapshot $s.Target }
        $apply = {
            param($s)
            $fresh = Read-WelaIisSacl $s.Target
            if ($fresh.Identity -cne $s.Observed.Identity -or $fresh.DescriptorBase64 -cne $s.Observed.DescriptorBase64) { throw 'Security descriptor changed after its journal; no write attempted.' }
            $null = Add-WelaIisSacl -Target $s.Target -Snapshot $fresh
            "Added Everyone success audit ACE ($($s.Rights)); owner, group, DACL and existing audit entries are preserved."
        }
        Invoke-WelaConfigurationControl -Context $Context -Id "Sacl/$($row.Kind)/$($row.Path)" -Kind Sacl -Target @{Kind = $row.Kind; Path = $row.Path} -Desired @{Sid = $script:WelaIisEveryone; Mask = $target.Mask; Flags = $target.Flags} -Read $read -Compliant $test -Apply $apply -CallbackState $state -Description "Audit Everyone $($row.Rights) success on $($row.Path) ($($row.Inheritance))."
    }
    if (-not @($Plan.Sacl.Targets).Count) {
        $status = if ($Plan.Sacl.Status -eq 'Unknown') { 'Failed' } else { 'Skipped' }
        $diagnostic = if ($Plan.Sacl.Status -ne 'Read') { $Plan.Sacl.Diagnostic } else { 'No ASP.NET AutoGenKeys key or aspnet_webadmin default.aspx exists on this host; nothing is created.' }
        $Context.Results.Add([pscustomobject][ordered]@{Id = 'Sacl/Targets'; Kind = 'Sacl'; Target = 'AutoGenKeys and aspnet_webadmin default.aspx'; Desired = 'Existing targets audited'; Before = $null; After = $null; Status = $status; Diagnostic = $diagnostic})
        Write-Host "[$status] Sacl/Targets $diagnostic" -ForegroundColor $(if ($status -eq 'Failed') { 'Red' } else { 'Yellow' })
    }
}

function Set-WelaIisAuditPolicyControls {
    param($Context)
    $unknownPrecedence = {
        param($value)
        if ($value.ValueExists -and ($value.Type -ne 'DWord' -or $value.Value -notin @(0, 1))) { return 'Unknown audit precedence type/value is preserved.' }
    }
    Set-WelaRegistryControl -Context $Context -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -PreserveWhen $unknownPrecedence
    Set-WelaAuditPolicyControl -Context $Context -Policy @{GUID = $script:WelaIisFileSystemGuid; Name = 'File System'} -Mask 1 -Mode minimum -RequirePrecedence
    Set-WelaAuditPolicyControl -Context $Context -Policy @{GUID = $script:WelaIisRegistryGuid; Name = 'Registry'} -Mask 1 -Mode minimum -RequirePrecedence
}

function Invoke-WelaIisAuditing {
    param([ValidateSet('Audit', 'Plan', 'Configure')][string]$Action = 'Audit',
          [ValidateSet('AuditPolicy', 'Sacl', 'W3cLogging')][string[]]$Control = @('AuditPolicy', 'Sacl', 'W3cLogging'),
          [switch]$ControlSpecified, [switch]$Auto, [switch]$DryRun, [string]$BackupPath, [string]$ResultsPath)
    if ($Action -ne 'Configure' -and ($Auto -or $DryRun -or $BackupPath -or $ControlSpecified)) { throw 'Control selection, consent, dry-run and backup options require Configure.' }
    $plan = Get-WelaIisAuditPlan
    if ($Action -eq 'Configure') {
        $context = New-WelaConfigurationContext -Auto:$Auto -DryRun:$DryRun -BackupPath $BackupPath
        if ($plan.Status -eq 'Unknown' -and -not $plan.Host) {
            $context.Results.Add([pscustomobject][ordered]@{Id = 'Iis/Host'; Kind = 'Host'; Target = 'Windows'; Desired = '64-bit Windows PowerShell'; Before = $null; After = $null; Status = 'Failed'; Diagnostic = $plan.Diagnostic})
        } else {
            # Policy first: a SACL produces no event until its subcategory is enabled.
            if ($Control -contains 'AuditPolicy') { Set-WelaIisAuditPolicyControls $context }
            if ($Control -contains 'Sacl') { Set-WelaIisSaclControls $context $plan }
            if ($Control -contains 'W3cLogging') {
                if ($plan.W3c.Status -eq 'NotInstalled') {
                    $context.Results.Add([pscustomobject][ordered]@{Id = 'IisLogging/Installed'; Kind = 'IisLogging'; Target = 'IIS'; Desired = 'W3C text logs'; Before = $null; After = $null; Status = 'Skipped'; Diagnostic = 'IIS is not installed; nothing to configure.'})
                    Write-Host '[Skipped] IisLogging/Installed IIS is not installed; nothing to configure.' -ForegroundColor Yellow
                } elseif ($plan.W3c.Status -eq 'Unknown') {
                    $context.Results.Add([pscustomobject][ordered]@{Id = 'IisLogging/State'; Kind = 'IisLogging'; Target = 'IIS'; Desired = 'W3C text logs'; Before = $null; After = $null; Status = 'Failed'; Diagnostic = $plan.W3c.Diagnostic})
                    Write-Host "[Failed] IisLogging/State $($plan.W3c.Diagnostic)" -ForegroundColor Red
                } else { Set-WelaIisW3cControls $context $plan }
            }
        }
        $report = Complete-WelaConfiguration -Context $context -Scope 'iis-exploit-telemetry-only' -SuccessMessage 'IIS exploit telemetry settings verified; inspect the rule readiness and skipped controls.'
        $report | Add-Member NoteProperty Plan $plan
        $report | Add-Member NoteProperty Controls @($Control)
        if (-not $DryRun) { $report | Add-Member NoteProperty Rules @(Get-WelaIisRuleReadiness (Get-WelaIisAuditPolicyState) (Get-WelaIisSaclPlan) (Get-WelaIisW3cPlan)) }
    } else {
        $report = [pscustomobject][ordered]@{ExitCode = $(if ($plan.Status -eq 'Unknown') { 1 } else { 0 }); Action = $Action; Scope = 'iis-exploit-telemetry-only'; Status = $plan.Status; Rules = $plan.Rules; Plan = $plan}
    }
    $report | Add-Member NoteProperty EventGeneration 'Unverified: policy, SACL and IIS configuration readback is not 4663, W3C log line, forwarding or rule-match evidence.'
    $report | Add-Member NoteProperty ReadyRuleCredit 0
    if ($ResultsPath) { try { $report | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $ResultsPath -Encoding UTF8 -ErrorAction Stop } catch { $report.ExitCode = 1; Write-Host "[Failed] Writing IIS auditing results: $_" -ForegroundColor Red } }
    return $report
}
