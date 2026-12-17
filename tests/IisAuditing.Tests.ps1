# Safe unit regressions for audit-iis and configure-iis: load the IIS functions from WELA.ps1 without dispatching
# WELA, and mock every host read and write (audit policy, SACLs, registry, appcmd).
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../WELA.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($assignment in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $node.Left.VariablePath.UserPath -like 'WelaIis*' }, $false)) {
    . ([scriptblock]::Create($assignment.Extent.Text))
}
foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -like '*WelaIis*' }, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
if (-not (Get-Command Invoke-WelaIisAuditing -ErrorAction SilentlyContinue)) { throw 'Missing function Invoke-WelaIisAuditing' }

$script:assertions = 0
function Assert($Value, [string]$Message) {
    if (-not $Value) {
        [Console]::WriteLine(($script:out -join [Environment]::NewLine))
        throw "FAILED: $Message"
    }
    $script:assertions++
}

$fs = $WelaIisFileSystemGuid
$reg = $WelaIisRegistryGuid
$autogen = 'MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
$webadmin = 'C:\Windows\WinSxS\amd64_netfx4-aspnet_webadmin_default_aspx_b03f5f7f11d50a3a_4.0.15805.0_none_0\default.aspx'
$profileSid = 'S-1-5-82-1111-2222-3333-4444-5555'
$profileKey = "USERS\$profileSid\Software\Microsoft\ASP.NET"

function Reset {
    $script:masks = @{ $fs = 2; $reg = 0 }
    $script:precedence = [pscustomobject]@{ State = 'NotConfigured'; Value = $null; Type = $null }
    # A failure-only Everyone entry does not satisfy the success requirement.
    $script:acl = @{ $autogen = @([pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 9; Flags = 0x80 + 2; Ordinary = $true }); $webadmin = @(); $profileKey = @() }
    $script:profiles = @()
    $script:pools = @((Pool 'Shop'))
    $script:userSids = @{ 'IIS APPPOOL\Shop' = $profileSid }
    $script:managerError = $false
    $script:opened = @()
    $script:listHku = 0
    $script:disposed = 0
    $script:onRestore = $null
    $script:installed = $true
    $script:hasAppcmd = $true
    $script:appcmdCalls = 0
    $script:privilegeRequests = 0
    $script:onAuditpol = $null
    $script:iis = @{
        Mode = 'Site'
        Central = [ordered]@{ enabled = 'false'; logExtFileFlags = 'Date,Time' }
        Defaults = [ordered]@{ logFormat = 'W3C'; enabled = 'true'; logTargetW3C = 'ETW'; logExtFileFlags = 'Date, Time, Cookie, ClientIP, UriStem, HttpStatus' }
        # IIS 8.5 and later: custom fields in the site defaults; a site lists its own entries or inherits these.
        CustomSupported = $true
        DefaultsCustom = @()
        Sites = @([ordered]@{ Name = 'Default Web Site'; Explicit = [ordered]@{}; Custom = $null }, [ordered]@{ Name = 'Legacy'; Explicit = [ordered]@{ logExtFileFlags = 'Date,Time' }; Custom = $null })
        Module = @{ Global = $true; Server = $true; DisabledApps = @() }
        Server = [ordered]@{ dontLog = 'false'; selectiveLogging = 'LogError' }
        Apps = [ordered]@{ 'Default Web Site/' = [ordered]@{}; 'Legacy/' = [ordered]@{ selectiveLogging = 'LogSuccessful' } }
    }
    $script:writes = New-Object System.Collections.Generic.List[string]
    $script:out = New-Object System.Collections.Generic.List[string]
    $script:backups = 0
    $script:backupFails = $false
    $script:storage = @{}
    $script:nativeConfig = @{}
    $script:failStage = $null
    $script:onBeforeSaved = $null
    $script:ignoreRestore = $false
    $script:sharedConfig = $false
    $script:ignoreSet = $false
    $script:failRead = $false
    $script:response = 'Y'
    $script:onPrompt = $null
    # Both IIS channels as IIS 10 registers them: disabled, 1 MB.
    $script:eventLogs = @{
        'Microsoft-IIS-Logging/Logs' = @{ Exists = $true; Enabled = $false; MaxSize = 1052672 }
        'Microsoft-IIS-Configuration/Operational' = @{ Exists = $true; Enabled = $false; MaxSize = 1052672 }
    }
    $script:eventLogFails = $false
    $script:failLogWrite = $null
    $script:failLogReply = $null
}

# --- Mocks (defined after loading, so they replace the real functions) ------------------------
function Write-Host { param([Parameter(Position = 0)]$Object, $ForegroundColor, [switch]$NoNewline) $script:out.Add([string]$Object) }
function Read-Host { param($Prompt) $script:out.Add("PROMPT: $Prompt"); if ($script:onPrompt) { & $script:onPrompt }; return $script:response }
function Enable-WelaPrivilege { param([string[]]$Privileges) $script:privilegeRequests++; @{ SeSecurityPrivilege = $true } }
function Test-WelaIisWebService { $script:installed }
function Get-WelaIisAppcmdPath { if ($script:hasAppcmd) { 'C:\Windows\System32\inetsrv\appcmd.exe' } }
function Get-WelaIisAutoGenKeyPaths { 'SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys' }
function Get-WelaIisWebAdminFiles { $webadmin }
# Mock the IIS API and registry handles so the real profile discovery runs.
function New-WelaIisServerManager {
    if ($script:managerError) { throw 'IIS configuration unavailable' }
    $m = [pscustomobject]@{ ApplicationPools = $script:pools }
    $m | Add-Member ScriptMethod Dispose { $script:disposed++ }
    $m
}
function Pool([string]$Name, [string]$Identity = 'ApplicationPoolIdentity', [string]$Account = '', [bool]$Load = $true, [string]$Runtime = 'v4.0') {
    [pscustomobject]@{ Name = $Name; ManagedRuntimeVersion = $Runtime; ProcessModel = [pscustomobject]@{ LoadUserProfile = $Load; IdentityType = $Identity; UserName = $Account } }
}
function Resolve-WelaIisAccountSid {
    param($Account)
    if (-not $script:userSids.ContainsKey($Account)) { throw 'Unresolvable account' }
    $script:userSids[$Account]
}
function Get-WelaIisLoadedProfileSids {
    $script:listHku++
    foreach ($entry in $script:profiles) { if ($entry.Loaded) { $entry.Sid } }
}
function Test-WelaIisRegisteredProfile { param($Sid) $script:profiles.Sid -contains $Sid }
function Open-WelaIisProfileKey {
    param($Sid)
    $script:opened += $Sid
    $entry = $script:profiles | Where-Object Sid -eq $Sid
    if ($entry.Denied) { throw [UnauthorizedAccessException]::new() }
    if ($entry.Unload) { $entry.Loaded = $false; return }
    $key = [pscustomobject]@{ Entry = $entry }
    $key | Add-Member ScriptMethod GetSubKeyNames { if ($this.Entry.Version) { $this.Entry.Version } else { '4.0.30319.0' } }
    $key | Add-Member ScriptMethod OpenSubKey {
        param($version)
        if ($this.Entry.ChildDenied) { throw [UnauthorizedAccessException]::new() }
        $child = [pscustomobject]@{ Entry = $this.Entry }
        $child | Add-Member ScriptMethod GetValueNames { if ($this.Entry.Values) { $this.Entry.Values } else { 'AutoGenKeyV4' } }
        $child | Add-Member ScriptMethod Close {}
        $child
    }
    $key | Add-Member ScriptMethod Close {}
    $key
}
function Read-WelaIisSaclAces {
    param($Target)
    if ($script:failRead) { throw 'A required privilege is not held by the client.' }
    if ($Target.NativeName -like 'USERS\*' -and -not (Test-WelaIisProfileLoaded $Target.NativeName)) { throw 'The system cannot find the file specified.' }
    return @($script:acl[$Target.NativeName])
}
function Get-WelaIisSaclChange {
    param($Target)
    $aces = @(Read-WelaIisSaclAces $Target)
    $before = ConvertTo-Json -InputObject $aces -Compress
    if (-not (Test-WelaIisSaclCompliant $aces $Target)) {
        $aces += [pscustomobject]@{ Sid = 'S-1-1-0'; Mask = $Target.Mask; Flags = $Target.Flags; Ordinary = $true }
    }
    [pscustomobject]@{ Before = $before; After = (ConvertTo-Json -InputObject $aces -Compress) }
}
function Set-WelaIisSaclImage {
    param($Target, $Image)
    Assert ($Target.NativeName -in @($autogen, $webadmin, $profileKey)) 'Only discovered targets are written.'
    $script:writes.Add("sacl:$($Target.NativeName):$($Target.Mask):$($Target.Flags)")
    # Windows PowerShell 5.1 returns JSON arrays as one pipeline object.
    $script:acl[$Target.NativeName] = @(foreach ($ace in (ConvertFrom-Json -InputObject $Image)) { $ace })
}
function Test-WelaIisLocalConfig { if ($script:sharedConfig) { throw 'Shared configuration' } }
function Get-WelaIisConfigFingerprint {
    param($Id, [switch]$Saved)
    if ($Saved) { return $script:nativeConfig[$Id] }
    ConvertTo-Json -InputObject $script:iis -Compress -Depth 10
}
function Write-WelaIisBackupFile {
    param($Id, $Stage, $Data)
    if ($script:failStage -eq $Stage) { throw 'Mock storage failure' }
    $script:storage.Add("$Id.$Stage", (ConvertTo-Json -InputObject $Data -Compress -Depth 8))
    if ($Stage -eq 'before' -and $script:onBeforeSaved) { & $script:onBeforeSaved }
}
function Read-WelaIisBackupFile {
    param($Id, $Stage)
    if ($script:storage.ContainsKey("$Id.$Stage")) { ConvertFrom-Json -InputObject $script:storage["$Id.$Stage"] }
}
function Get-WelaIisPrecedence { $script:precedence }
function Set-ItemProperty {
    param($LiteralPath, $Name, $Value, $Type, $ErrorAction)
    Assert ($LiteralPath -eq 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -and $Name -ceq 'SCENoApplyLegacyAuditPolicy' -and $Value -in @(0,1) -and $Type -ceq 'DWord') 'Only typed audit precedence is written.'
    $script:writes.Add('precedence')
    $script:precedence = [pscustomobject]@{ State = $(if ($Value) { 'Enabled' } else { 'Disabled' }); Value = $Value; Type = 'DWord' }
}
function Remove-ItemProperty {
    param($LiteralPath, $Name, $ErrorAction)
    Assert ($LiteralPath -eq 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -and $Name -ceq 'SCENoApplyLegacyAuditPolicy') 'Only the previously absent precedence value is removed.'
    $script:writes.Add('remove precedence')
    $script:precedence = [pscustomobject]@{ State = 'NotConfigured'; Value = $null; Type = $null }
}
function Get-WelaIisAuditPolicyMask { param($Guid) $script:masks[$Guid] }
function Invoke-WelaIisAuditpol {
    param($Guid, [switch]$DisableSuccess)
    $script:writes.Add("auditpol:$Guid")
    $script:masks[$Guid] = if ($DisableSuccess) { $script:masks[$Guid] -band 2 } else { $script:masks[$Guid] -bor 1 }
    if ($script:onAuditpol) { & $script:onAuditpol }
}
function Attr($Map) { (@($Map.Keys | ForEach-Object { "$_=""$($Map[$_])""" }) -join ' ') }
function CustomXml($Fields) {
    if (-not $script:iis.CustomSupported) { return '' }
    '<customFields maxCustomFieldLength="4096">' + (@($Fields | Where-Object { $_ } | ForEach-Object { "<add logFieldName=""$($_.logFieldName)"" sourceName=""$($_.sourceName)"" sourceType=""$($_.sourceType)"" />" }) -join '') + '</customFields>'
}
# appcmd lists a site's own custom fields, or the site defaults' entries when it has none.
function EffectiveCustom($Site) { if ($null -ne $Site.Custom) { $Site.Custom } else { $script:iis.DefaultsCustom } }
function Field([string]$Name, [string]$Source = $Name, [string]$Type = 'RequestHeader') { [ordered]@{ logFieldName = $Name; sourceName = $Source; sourceType = $Type } }
function Read-WelaIisEventLog {
    param([string]$Name)
    if ($script:eventLogFails) { throw 'Access is denied.' }
    Assert ($script:eventLogs.ContainsKey($Name)) "Only the managed IIS event logs are read: $Name"
    $log = $script:eventLogs[$Name]
    [pscustomobject]@{ Name = $Name; Exists = [bool]$log.Exists; Enabled = [bool]$log.Enabled; MaxSize = [long]$log.MaxSize }
}
function Invoke-WelaIisWevtutil {
    param([string[]]$Arguments)
    Assert ($Arguments.Count -in @(3,4) -and $Arguments[0] -ceq 'sl' -and $script:eventLogs.ContainsKey($Arguments[1])) "Only wevtutil sl on the managed IIS event logs: $($Arguments -join ' ')"
    $script:writes.Add("wevtutil:$($Arguments -join ' ')")
    if ($script:failLogWrite -eq $Arguments[1]) { throw 'The channel update failed.' }
    $log = $script:eventLogs[$Arguments[1]]
    foreach ($option in $Arguments[2..($Arguments.Count - 1)]) {
        if ($option -cmatch '^/e:(true|false)$') { $log.Enabled = $Matches[1] -eq 'true' }
        elseif ($option -cmatch '^/ms:([0-9]+)$') { $log.MaxSize = [long]$Matches[1] }
        else { throw "Unexpected wevtutil option $option" }
    }
    if ($script:failLogReply -eq $Arguments[1]) { throw 'The channel changed but the command reported failure.' }
}
function Effective($App) {
    $e = [ordered]@{}
    foreach ($k in $script:iis.Server.Keys) { $e[$k] = $script:iis.Server[$k] }
    foreach ($k in $script:iis.Apps[$App].Keys) { $e[$k] = $script:iis.Apps[$App][$k] }
    $e
}
function Invoke-WelaIisAppcmd {
    param([string[]]$Arguments)
    $script:appcmdCalls++
    $a = $Arguments -join ' '
    if ($Arguments[0] -eq 'list') {
        if ($a -like '*system.applicationHost/log*') { return "noise`n<appcmd><CONFIG><system.applicationHost-log centralLogFileMode=""$($script:iis.Mode)""><centralW3CLogFile $(Attr $script:iis.Central) /></system.applicationHost-log></CONFIG></appcmd>" }
        if ($a -like '*applicationHost/sites*/config:*') { return "<appcmd><CONFIG><system.applicationHost-sites><site name=""x"" id=""9""><logFile logFormat=""IIS"" /></site><siteDefaults><logFile $(Attr $script:iis.Defaults)>$(CustomXml $script:iis.DefaultsCustom)</logFile></siteDefaults></system.applicationHost-sites></CONFIG></appcmd>" }
        if ($a -like '*applicationHost/sites*') { return '<appcmd><CONFIG><system.applicationHost-sites>' + (@($script:iis.Sites | ForEach-Object { "<site name=""$($_.Name)""><logFile $(Attr $_.Explicit)>$(CustomXml (EffectiveCustom $_))</logFile></site>" }) -join '') + '<siteDefaults><logFile logFormat="W3C" /></siteDefaults></system.applicationHost-sites></CONFIG></appcmd>' }
        if ($a -like '*system.webServer/globalModules*') { return '<appcmd><CONFIG><system.webServer-globalModules><add name="UriCacheModule" image="x" />' + $(if ($script:iis.Module.Global) { '<add name="HttpLoggingModule" image="%windir%\System32\inetsrv\loghttp.dll" />' }) + '</system.webServer-globalModules></CONFIG></appcmd>' }
        if ($a -like '*system.webServer/modules*') {
            $enabled = $script:iis.Module.Server -and $script:iis.Module.DisabledApps -notcontains $Arguments[2]
            return '<appcmd><CONFIG><system.webServer-modules><add name="StaticFileModule" lockItem="true" />' + $(if ($enabled) { '<add name="HttpLoggingModule" lockItem="true" />' }) + '</system.webServer-modules></CONFIG></appcmd>'
        }
        if ($Arguments[1] -eq 'app') {
            $names = @($script:iis.Apps.Keys | Where-Object { $Arguments[2] -eq '/xml' -or $_ -ceq $Arguments[2] })
            return '<appcmd>' + (@($names | ForEach-Object { "<APP APP.NAME=""$_"" />" }) -join '') + '</appcmd>'
        }
        if ($a -like '*httpLogging*') { $m = if ($Arguments[2] -like '-section:*') { $script:iis.Server } else { Effective $Arguments[2] }; return "<appcmd><CONFIG><system.webServer-httpLogging $(Attr $m) /></CONFIG></appcmd>" }
        throw "Unexpected list: $a"
    }
    if ($Arguments[0] -eq 'add' -and $Arguments[1] -eq 'backup') {
        if ($script:backupFails) { throw 'ERROR ( message:Cannot create backup. )' }
        Assert ($Arguments[2] -like 'WELA-*') 'Backups are named WELA-<timestamp>.'
        $script:nativeConfig.Add($Arguments[2], (Get-WelaIisConfigFingerprint))
        $script:backups++; $script:writes.Add('backup'); return 'BACKUP object "WELA" added'
    }
    if ($Arguments[0] -eq 'restore' -and $Arguments[1] -eq 'backup') {
        $script:writes.Add('restore')
        if ($script:onRestore) { & $script:onRestore }
        if (-not $script:ignoreRestore) { $script:iis = ConvertFrom-Json -InputObject $script:nativeConfig[$Arguments[2]] }
        return 'Restored'
    }
    Assert ($Arguments[0] -eq 'set') "Only list, add backup and set are used: $a"
    Assert ($script:backups -ge 1) 'IIS is backed up before the first change.'
    $script:writes.Add("appcmd:$a")
    if ($script:ignoreSet) { return }
    $values = @($Arguments | Where-Object { $_ -like '/*:*' -and $_ -ne '/commit:apphost' } | ForEach-Object { $i = $_.IndexOf(':'); [pscustomobject]@{ Name = $_.Substring(1, $i - 1); Value = $_.Substring($i + 1) } })
    # Collection adds, as appcmd parses them. Central W3C logs have no customFields element.
    $adds = @(foreach ($add in @($Arguments | Where-Object { $_ -like '/+*' })) {
        if ($add -cnotmatch "^/\+(?<prefix>.*)customFields\.\[logFieldName='(?<n>[^']+)',sourceName='(?<s>[^']+)',sourceType='(?<t>[^']+)'\]$") { throw "Unexpected add: $add" }
        if (-not $script:iis.CustomSupported -or $Matches.prefix -notin @('siteDefaults.logFile.', 'logFile.')) { throw "ERROR ( message:Unknown attribute ""$($add.Substring(2))"". )" }
        [pscustomobject]@{ Prefix = $Matches.prefix; Entry = (Field $Matches.n $Matches.s $Matches.t) }
    })
    $addTo = {
        param($Existing, $Entry)
        if (@($Existing | Where-Object { $_ -and $_.logFieldName -ieq $Entry.logFieldName }).Count) { throw "ERROR ( message:Cannot add duplicate collection entry of type 'add' with unique key attribute 'logFieldName' set to '$($Entry.logFieldName)'. )" }
        , (@($Existing | Where-Object { $_ }) + $Entry)
    }
    if ($a -like '*system.applicationHost/sites*') {
        foreach ($v in $values) { Assert ($v.Name -like 'siteDefaults.logFile.*') 'siteDefaults only.'; $script:iis.Defaults[$v.Name.Substring(21)] = $v.Value }
        foreach ($add in $adds) { Assert ($add.Prefix -ceq 'siteDefaults.logFile.') 'siteDefaults custom fields only.'; $script:iis.DefaultsCustom = & $addTo $script:iis.DefaultsCustom $add.Entry }
    }
    elseif ($Arguments[1] -eq 'site') {
        $site = @($script:iis.Sites | Where-Object { $_.Name -ceq $Arguments[2] }); Assert ($site.Count -eq 1) 'Known site.'
        foreach ($v in $values) { $site[0].Explicit[$v.Name.Substring(8)] = $v.Value }
        # Like IIS, the first add to a site that inherits starts its own list without the inherited entries.
        foreach ($add in $adds) { Assert ($add.Prefix -ceq 'logFile.') 'Site custom fields only.'; $site[0].Custom = & $addTo $site[0].Custom $add.Entry }
    }
    elseif ($a -like '*system.applicationHost/log*') { Assert (-not $adds.Count) 'No central custom fields.'; foreach ($v in $values) { $script:iis.Central[$v.Name.Substring(18)] = $v.Value } }
    elseif ($a -like '*httpLogging*') { $m = if ($Arguments[2] -like '-section:*') { $script:iis.Server } else { $script:iis.Apps[$Arguments[2]] }; foreach ($v in $values) { $m[$v.Name] = $v.Value } }
    else { throw "Unexpected set: $a" }
}
function Configure([string[]]$Control = @('AuditPolicy', 'Sacl', 'W3cLogging'), [switch]$Prompt) { Invoke-WelaIisAuditing -Action Configure -Control $Control -Auto:(-not $Prompt) }
function Row($Report, $Id) { @($Report.Results | Where-Object { $_.Id -ceq $Id })[0] }
function Rule($Rules, $Id) { @($Rules | Where-Object { $_.Id -ceq $Id })[0] }
function Scope($Report, $Id) { @($Report.Plan.W3c.Scopes | Where-Object { $_.Id -ceq $Id })[0] }
function Printed([string]$Pattern) { @($script:out | Where-Object { $_ -match $Pattern }).Count -gt 0 }

# --- Audit -------------------------------------------------------------------------------------
Reset
$r = Invoke-WelaIisAuditing -Action Audit
Assert ($r.Errors -eq 0 -and $script:writes.Count -eq 0) 'Audit reads without writing.'
Assert ((Rule $r.Rules '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5').State -ceq 'Missing') 'The WinSxS rule lacks File System auditing and its audit entry.'
$bleed = (Rule $r.Rules 'kumade-sigma-scan-iis2bleed').Missing -join ' '
$nemes = (Rule $r.Rules 'kumade-sigma-scan-nemesiis').Missing -join ' '
Assert ($bleed -match 'Win32Status' -and $bleed -match 'selectiveLogging' -and $nemes -notmatch 'Win32Status' -and $nemes -match 'UriQuery') 'Each W3C rule lists only the fields it reads, plus shared settings.'
$bypass = (Rule $r.Rules 'kumade-sigma-scan-cve-2026-105519').Missing -join ' '
Assert ($nemes -match 'TimeTaken' -and $nemes -match 'UserAgent' -and $nemes -notmatch 'UserName' -and $bleed -notmatch 'TimeTaken|UserAgent|UserName' -and $bypass -match 'UserName' -and $bypass -notmatch 'Win32Status|TimeTaken|UserAgent') 'The new fields are reported only against the rules that read them.'
Assert (-not @($r.Rules | Where-Object { ($_.Missing -join ' ') -match '\bMethod\b' }).Count -and (Printed 'Method, UserName, UserAgent, TimeTaken')) 'cs-method is a triage field: required in the logs, not by a rule.'
Assert ((Scope $r "Site 'Default Web Site'").Status -ceq 'FollowsSiteDefaults' -and (Scope $r "Site 'Legacy'").Status -ceq 'ChangeRequired') 'Sites follow the site defaults unless they have their own logFile values.'
Assert ((@($r.Plan.Sacl.Targets | Where-Object { $_.NativeName -eq $autogen })[0]).Status -ceq 'ChangeRequired') 'A failure-only entry does not satisfy the success requirement.'
Assert ((Printed '^\s+\[MISSING\] File System success auditing \(current: Failure\)') -and (Printed '\[MISSING\] HKLM\\SOFTWARE\\Microsoft\\ASP.NET') -and (Printed '\[MISSING\] Request logging for ''Default Web Site/''') -and (Printed '\[MISSING\] Request logging for ''Legacy/''')) 'Audit prints effective request settings without guessing inheritance.'
Assert (-not (Printed '^PROMPT')) 'Audit never prompts.'
Assert (-not (Printed 'Additional verification|Application request logging:|^\[WARN\]')) 'Read-only Audit keeps per-application details without a configuration plan.'

# --- Configure ---------------------------------------------------------------------------------
Reset
$r = Configure
Assert ($r.Errors -eq 0 -and -not $r.Aborted) 'Configure succeeds on a supported host.'
Assert ($script:precedence.Value -eq 1 -and $script:masks[$fs] -eq 3 -and $script:masks[$reg] -eq 1) 'Precedence and success auditing are enabled, and an existing failure bit is kept.'
Assert ($script:writes.IndexOf('precedence') -lt $script:writes.IndexOf("auditpol:$fs")) 'Precedence is set before the subcategories.'
Assert ($script:writes -contains "sacl:${autogen}:9:66" -and $script:writes -contains "sacl:${webadmin}:1:64") 'Registry and file targets get the exact audit entries.'
Assert ($script:iis.Defaults.logExtFileFlags -ceq 'Date,Time,Cookie,ClientIP,UriStem,HttpStatus,UriQuery,HttpSubStatus,Win32Status,Method,UserName,UserAgent,TimeTaken' -and $script:iis.Defaults.logTargetW3C -ceq 'ETW,File') 'Missing fields and the File target are added; existing ones keep their order.'
Assert ($script:iis.Sites[1].Explicit.logExtFileFlags -ceq 'Date,Time,ClientIP,UriStem,UriQuery,HttpStatus,HttpSubStatus,Win32Status,Method,UserName,UserAgent,TimeTaken' -and -not $script:iis.Sites[0].Explicit.Count) 'Only the site with its own values is changed.'
Assert ($script:iis.Server.selectiveLogging -ceq 'LogAll' -and $script:iis.Apps['Legacy/'].selectiveLogging -ceq 'LogAll' -and -not $script:iis.Apps['Default Web Site/'].Count) 'Server logging and the overriding application log every request.'
Assert ($script:backups -eq 1 -and $script:writes.IndexOf('backup') -lt $script:writes.IndexOf(@($script:writes | Where-Object { $_ -like 'appcmd:*' })[0])) 'IIS is backed up once, before the first IIS change.'
Assert (@($r.Rules | Where-Object { $_.State -ne 'Ready' }).Count -eq 0) 'All five rules are ready afterwards.'
Assert (@($r.Results | Where-Object { $_.Status -eq 'Applied' }).Count -eq 9 -and (Row $r "Request logging for 'Default Web Site/'").Status -eq 'AlreadyCompliant') 'Nine changes and one application fixed by inheritance.'
Assert ((Printed '^Additional verification:') -and (Printed 'Recheck application request logging \(2 affected\)') -and -not (Printed 'Request logging for ''(Default Web Site|Legacy)/''')) 'Configure groups routine checks in the report, plan and results.'
Assert ((Printed 'Applications checked: 2$') -and (Printed 'No local change needed: 1$') -and (Printed 'Application overrides corrected: 1$') -and (Printed 'Failed: 0$')) 'The summary separates inherited coverage from local overrides.'
Assert ((Printed 'Security log volume') -and (Printed 'sensitive URL query') -and -not (Printed '^PROMPT')) 'Auto still reports consequences without prompting.'

$before = $script:writes.Count
$script:out.Clear()
$again = Configure -Prompt
Assert ($again.Errors -eq 0 -and $script:writes.Count -eq $before -and @($again.Results).Count -eq 0 -and $script:backups -eq 1) 'A second run is idempotent.'
Assert ((Printed 'Nothing to change') -and -not (Printed '^PROMPT')) 'A compliant host is not prompted.'
Assert (-not (Printed 'Application request logging:|Additional verification:|^\[WARN\]')) 'A no-op produces no change warnings or recheck summary.'

Reset
$script:response = 'n'
$r = Configure -Prompt
Assert ($r.Aborted -and $script:writes.Count -eq 0 -and (Printed '^PROMPT: Apply changes\? \(Y/n\)') -and (Printed 'only where still needed')) 'Declining the combined plan changes nothing.'
Assert ($script:out.IndexOf('Additional verification:') -lt $script:out.IndexOf('PROMPT: Apply changes? (Y/n)') -and -not (Printed 'Applications checked:')) 'The recheck plan precedes confirmation, and declining does not claim results.'

Reset
$script:iis.Apps['Legacy/'].selectiveLogging = $script:iis.Server.selectiveLogging
$r = Configure
Assert ($r.Errors -eq 0 -and $script:iis.Apps['Legacy/'].selectiveLogging -eq 'LogAll' -and -not $script:iis.Apps['Default Web Site/'].Count) 'Equal explicit application settings are fixed after the server, while inherited settings stay inherited.'
Assert (@($r.Rules | Where-Object { $_.State -ne 'Ready' }).Count -eq 0) 'All rules are ready in one run even with an identical override.'
$before = $script:writes.Count
$again = Configure
Assert ($again.Errors -eq 0 -and $script:writes.Count -eq $before) 'No second write or backup is needed for a formerly identical override.'

# Count appcmd invocations instead of timing mock operations. A full reread on each
# write used to issue 1,690 calls with 25 applications.
$script:iis.Apps = [ordered]@{}
foreach ($idx in 1..25) { $script:iis.Apps["App$idx/"] = [ordered]@{ selectiveLogging = 'LogError' } }
$script:out.Clear()
$script:response = 'n'
$before = $script:writes.Count
$r = Configure -Prompt -Control W3cLogging
Assert ($r.Aborted -and $script:writes.Count -eq $before -and (Printed '^PROMPT: Apply changes\?') -and (Printed 'Recheck application request logging \(25 affected\)')) 'An application-only plan still requires consent.'
Assert ((Printed '^Planned changes:') -and -not (Printed 'Additional verification:|No local change needed|Security log volume|App[0-9]+/')) 'Application-only preview is concise and does not show unselected controls.'
$script:out.Clear()
$script:appcmdCalls = 0
$r = Configure -Control W3cLogging
Assert ($r.Errors -eq 0 -and @($r.Results | Where-Object Status -eq 'Applied').Count -eq 25 -and $script:appcmdCalls -le 270) "Scoped readbacks for 25 apps ($script:appcmdCalls appcmd calls)."
Assert ((Printed 'Applications checked: 25$') -and (Printed 'Application overrides corrected: 25$') -and -not (Printed 'App[0-9]+/')) 'A large set of application overrides produces a single summary.'
Assert ((Printed '^Detection rules after the changes:') -and @($r.Results | Where-Object Application).Count -eq 25) 'Application-only runs keep final verification and individual result objects.'

# If the server and most applications share an inherited value, only the actual overrides need writes.
$script:iis.Server.selectiveLogging = 'LogError'
foreach ($idx in 1..25) {
    $script:iis.Apps["App$idx/"] = [ordered]@{}
    if ($idx -le 3) { $script:iis.Apps["App$idx/"].selectiveLogging = 'LogError' }
}
$script:out.Clear()
$r = Configure -Control W3cLogging
Assert ($r.Errors -eq 0 -and (Printed 'Applications checked: 25$') -and (Printed 'No local change needed: 22$') -and (Printed 'Application overrides corrected: 3$') -and (Printed 'Failed: 0$')) 'A 25-application server reports the exact 22/3 split.'
Assert (@($r.Results | Where-Object { $_.Application -and $_.Status -eq 'Applied' }).Count -eq 3 -and -not (Printed 'App[0-9]+/')) 'The server setting is excluded from the application totals.'

# --- Settings that are reported, not changed -----------------------------------------------------
Reset
$script:iis.Mode = 'CentralBinary'
Assert ((Invoke-WelaIisAuditing).Errors -eq 1) 'Audit fails when central binary logging blocks W3C.'
$r = Configure
Assert ($r.Errors -eq 1 -and (Row $r 'Central logging').Status -ceq 'Blocked' -and -not @($script:writes | Where-Object { $_ -like '*applicationHost/log*' }).Count) 'Central binary logging is reported, not converted.'
Assert ($script:iis.Server.selectiveLogging -ceq 'LogAll' -and $script:masks[$fs] -eq 3) 'The other settings are still applied.'

Reset
$script:iis.Mode = 'CentralW3C'
$r = Configure
Assert ($r.Errors -eq 0 -and $script:iis.Central.enabled -ceq 'true' -and $script:iis.Central.logExtFileFlags -ceq 'Date,Time,ClientIP,UriStem,UriQuery,HttpStatus,HttpSubStatus,Win32Status,Method,UserName,UserAgent,TimeTaken,SiteName' -and -not @($script:writes | Where-Object { $_ -like '*siteDefaults*' }).Count) 'Central W3C logging is configured instead of the site defaults.'
Assert (@($r.Rules | Where-Object State -ne 'Ready').Count -eq 0) 'All rules are ready after central configuration.'

# An existing central log may have every per-site field yet no site identity.
$script:iis.Central.logExtFileFlags = ($WelaIisW3cFields + 'Cookie') -join ','
$before = $script:writes.Count
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($script:writes.Count -eq $before -and (Scope $a 'Central W3C log').Missing -ceq 'SiteName' -and $a.Plan.W3c.Diagnostic -match 'SiteName') 'Central W3C audit reports the missing site field without writing.'
foreach ($id in @('kumade-sigma-scan-iis2bleed', 'kumade-sigma-scan-cve-2026-105519')) {
    Assert ((Rule $a.Rules $id).State -ceq 'Missing' -and (Rule $a.Rules $id).Missing -match 'SiteName') "Central correlation $id requires site identity."
}
Assert ((Rule $a.Rules 'kumade-sigma-scan-nemesiis').State -ceq 'Ready') 'Single-request rules still work without a site field.'
$r = Configure -Control W3cLogging
Assert ($r.Errors -eq 0 -and $script:iis.Central.logExtFileFlags -ceq (($WelaIisW3cFields + 'Cookie' + 'SiteName') -join ',')) 'Configure adds SiteName alone and preserves custom fields.'
$before = $script:writes.Count
$r = Configure -Control W3cLogging
Assert ($r.Errors -eq 0 -and $script:writes.Count -eq $before) 'Central logging does not need a second write.'

# Removing only the query breaks bypass exclusions, but not IIS2Bleed.
$script:iis.Central.logExtFileFlags = $script:iis.Central.logExtFileFlags.Replace(',UriQuery', '')
$a = Invoke-WelaIisAuditing -Action Audit
Assert ((Rule $a.Rules 'kumade-sigma-scan-cve-2026-105519').Missing -match 'UriQuery') 'The bypass rules consult the query when excluding other indicators.'
Assert ((Rule $a.Rules 'kumade-sigma-scan-iis2bleed').State -ceq 'Ready') 'IIS2Bleed does not require UriQuery.'

Reset
$script:iis.Module.Global = $false; $script:iis.Module.Server = $false
$a = Invoke-WelaIisAuditing -Action Audit
$m = Scope $a 'IIS HTTP Logging module'
Assert ($a.Errors -eq 1 -and $m.Status -ceq 'Blocked' -and $m.Diagnostic -match 'not installed' -and $a.Plan.W3c.Status -ceq 'Blocked' -and (Printed '\[BLOCKED\] IIS HTTP Logging module')) 'A missing HTTP Logging role service is reported as blocked and fails Audit.'
Assert (@($a.Rules | Where-Object { $_.Id -like 'kumade-*' -and ($_.Missing -join ' ') -match 'HttpLoggingModule' }).Count -eq 3 -and ((Rule $a.Rules '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5').Missing -join ' ') -notmatch 'HTTP Logging') 'Only the W3C rules depend on the logging module.'
$r = Configure
Assert ($r.Errors -eq 1 -and (Row $r 'IIS HTTP Logging module').Status -ceq 'Blocked' -and $script:iis.Server.selectiveLogging -ceq 'LogAll' -and $script:masks[$fs] -eq 3) 'Configure reports the missing module without installing it and applies the other settings.'
Reset
$script:iis.Module.Server = $false
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($a.Errors -eq 1 -and (Scope $a 'IIS HTTP Logging module').Diagnostic -match 'not enabled') 'An installed but disabled module is reported as not enabled.'

Reset
$null = Configure
$script:iis.Module.DisabledApps = @('Legacy/')
$a = Invoke-WelaIisAuditing
Assert ($a.Errors -eq 1 -and (Scope $a "IIS HTTP Logging module for 'Legacy/'").Status -eq 'Blocked') 'An application can disable the server module.'
Assert (@($a.Rules | Where-Object { $_.State -eq 'Missing' -and $_.Id -like 'kumade-*' -and ($_.Missing -join ' ') -match 'Legacy/' }).Count -eq 3) 'An application override blocks all three W3C rule groups.'
$before = $script:writes.Count
$r = Configure -Control W3cLogging
Assert ($r.Errors -eq 1 -and $script:writes.Count -eq $before) 'Module overrides are reported without reinstalling or editing modules.'
Assert ((Printed "^\[BLOCKED\] IIS HTTP Logging module for 'Legacy/'") -and -not (Printed '^PROMPT:')) 'Per-application module blockers remain visible.'

Reset
$script:iis.Mode = 'Unexpected'
Assert ((Invoke-WelaIisAuditing).Errors -eq 1) 'An unknown central mode fails Audit even when other scopes can be read.'

Reset
$script:installed = $false
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($a.Errors -eq 0 -and $a.Plan.Sacl.Status -ceq 'NotInstalled' -and $a.Plan.W3c.Status -ceq 'NotInstalled' -and @($a.Rules | Where-Object { $_.State -ne 'NotApplicable' }).Count -eq 0) 'Hosts without IIS are not applicable.'
$r = Configure
Assert ($r.Errors -eq 0 -and $script:writes.Count -eq 0 -and $script:privilegeRequests -eq 0 -and $script:appcmdCalls -eq 0) 'No system-wide changes without W3SVC, even if the management tools exist.'

Reset
$script:hasAppcmd = $false
$a = Invoke-WelaIisAuditing
$r = Configure -Prompt
Assert ($a.Errors -eq 1 -and $r.Errors -eq 1 -and (Printed 'appcmd.exe is unavailable') -and $script:writes.Count -eq 0 -and -not (Printed '^PROMPT:')) 'Missing appcmd with IIS installed is an error and prevents all writes.'

Reset
$script:precedence = [pscustomobject]@{ State = 'Unknown'; Value = '1'; Type = 'String' }
Assert ((Invoke-WelaIisAuditing).Errors -eq 1) 'Unknown precedence fails Audit.'
$r = Configure -Control AuditPolicy
Assert ($r.Errors -eq 1 -and $script:writes -notcontains 'precedence' -and $script:masks[$reg] -eq 0 -and (Row $r 'SCENoApplyLegacyAuditPolicy').Status -ceq 'Failed') 'An unexpected precedence value is kept and blocks the subcategory writes.'

# --- Rechecks between the plan and each write ------------------------------------------------------
Reset
$script:onPrompt = { $script:installed = $false }
$r = Configure -Prompt
Assert ($r.Errors -eq 1 -and $script:writes.Count -eq 0) 'Losing IIS during confirmation stops all changes.'

Reset
$script:precedence = [pscustomobject]@{ State = 'Enabled'; Value = 1; Type = 'DWord' }
$script:onPrompt = { $script:precedence = [pscustomobject]@{ State = 'Unknown'; Value = 5; Type = 'DWord' } }
$r = Configure -Prompt -Control AuditPolicy
Assert ($r.Errors -eq 1 -and $script:writes.Count -eq 0) 'An initially enabled precedence is rechecked before auditpol.'

Reset
$script:onAuditpol = { $script:precedence = [pscustomobject]@{ State = 'Disabled'; Value = 0; Type = 'DWord' } }
$r = Configure -Control AuditPolicy
Assert ($r.Errors -eq 1 -and $script:masks[$fs] -eq 3 -and $script:masks[$reg] -eq 0) 'A precedence change between subcategory writes stops the second write.'

Reset
$script:onAuditpol = { if ($script:masks[$reg] -eq 1) { $script:masks[$fs] = 2 } }
$r = Configure -Control AuditPolicy
Assert ($r.Errors -eq 1 -and (Row $r 'AuditPolicy').Status -eq 'Failed') 'The final inventory catches a setting reverted after successful readback.'

Reset
$script:onPrompt = { $script:iis.Apps.Remove('Legacy/') }
$r = Configure -Prompt -Control W3cLogging
Assert ($r.Errors -eq 1 -and (Row $r "Request logging for 'Legacy/'").Detail -match 'no longer exists' -and -not @($script:writes | Where-Object { $_ -like 'appcmd:set config Legacy/*' }).Count) 'A vanished application must not receive a new configuration path.'
Assert ((Printed "^\[ERROR\] Request logging for 'Legacy/'.*no longer exists") -and (Printed 'Failed: 1$') -and (Printed 'No local change needed: 1$')) 'A failed application recheck stays visible by name and is counted once.'

Reset
$script:onPrompt = { $script:iis.Apps['New/'] = [ordered]@{ dontLog = 'true' } }
$r = Configure -Prompt -Control W3cLogging
Assert ($r.Errors -eq 1 -and (Row $r 'W3cLogging').Status -eq 'Failed' -and $script:iis.Apps['New/'].dontLog -eq 'true') 'A newly discovered override fails final verification without an unapproved write.'

Reset
$script:onPrompt = { $script:precedence = [pscustomobject]@{ State = 'Unknown'; Value = 5; Type = 'DWord' } }
$r = Configure -Prompt -Control AuditPolicy
Assert ($r.Errors -eq 1 -and $script:writes.Count -eq 0) 'A precedence value that changed after the prompt is not overwritten.'

Reset
$script:onPrompt = { $script:acl[$webadmin] = @([pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 1; Flags = 64; Ordinary = $true }) }
$r = Configure -Prompt -Control Sacl
Assert ((Row $r $webadmin).Status -ceq 'AlreadyCompliant' -and $script:writes -notcontains "sacl:${webadmin}:1:64") 'An audit entry added by someone else after the prompt is not duplicated.'

Reset
$script:onPrompt = { $script:iis.Server.selectiveLogging = 'LogAll' }
$r = Configure -Prompt -Control W3cLogging
Assert ((Row $r 'Request logging (server)').Status -ceq 'AlreadyCompliant' -and -not @($script:writes | Where-Object { $_ -like 'appcmd:set config -section:system.webServer/httpLogging*' }).Count) 'An IIS setting fixed after the prompt is not written again.'

Reset
$script:onPrompt = { $script:iis.Mode = 'CentralBinary' }
$r = Configure -Prompt -Control W3cLogging
Assert ((Row $r 'Site defaults').Status -ceq 'Failed' -and (Row $r 'Site defaults').Detail -match 'centralLogFileMode changed' -and -not @($script:writes | Where-Object { $_ -like '*siteDefaults*' }).Count) 'A logging mode change after the prompt refuses the site writes.'

Reset
$script:backupFails = $true
$r = Configure -Control W3cLogging
Assert ($r.Errors -ge 1 -and $script:writes.Count -eq 0 -and (Row $r 'Backup').Detail -match 'Cannot create backup') 'No IIS change is made without a backup.'

Reset
$script:ignoreSet = $true
$r = Configure -Control W3cLogging
Assert ($r.Errors -ge 1 -and (Row $r 'Site defaults').Status -ceq 'Failed' -and (Row $r 'Site defaults').Detail -match 'did not read back') 'A change that does not read back is reported as failed.'

# --- Selection, unreadable state and helpers -------------------------------------------------------
Reset
$r = Configure -Control W3cLogging
Assert ($r.Errors -eq 0 -and $script:masks[$reg] -eq 0 -and $script:writes -notcontains 'precedence' -and -not @($script:writes | Where-Object { $_ -like 'sacl:*' }).Count -and $script:iis.Server.selectiveLogging -ceq 'LogAll') 'Control selection limits changes to IIS logging.'
Assert ((Printed 'sensitive URL query') -and -not (Printed 'Security log volume')) 'IIS-only configuration warns about IIS logging only.'

Reset
$r = Configure -Control AuditPolicy
Assert ((Printed 'Security log volume') -and -not (Printed 'sensitive URL query|Additional verification:|Application request logging:')) 'Policy-only configuration does not plan or report application writes.'

Reset
$script:failRead = $true
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($a.Errors -eq 1 -and $a.Plan.Sacl.Status -ceq 'Unknown' -and $a.Plan.Sacl.Targets[0].Diagnostic -match 'SeSecurityPrivilege' -and (Rule $a.Rules '8a02565f-8de3-49f1-a0cf-9e10a797632e').State -ceq 'Missing') 'An unreadable SACL is unknown, not compliant.'
$r = Configure -Control Sacl
Assert ($r.Errors -eq 2 -and -not @($script:writes | Where-Object { $_ -like 'sacl:*' }).Count) 'Unreadable SACLs are not written.'

$t = [pscustomobject]@{ Mask = 9; Flags = 66 }
foreach ($case in @(@{ Flags = 0x52; Ok = $true }, @{ Flags = 0x4A; Ok = $false }, @{ Flags = 0x46; Ok = $false }, @{ Flags = 0x82; Ok = $false }, @{ Flags = 0x40; Ok = $false }, @{ Flags = 0xC2; Ok = $true })) {
    Assert ((Test-WelaIisSaclCompliant @([pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 0x2001F; Flags = $case.Flags; Ordinary = $true }) $t) -eq $case.Ok) "Audit entry flags $($case.Flags)."
}
Assert (-not (Test-WelaIisSaclCompliant @([pscustomobject]@{ Sid = 'S-1-5-11'; Mask = 9; Flags = 66; Ordinary = $true }) $t)) 'Another principal does not cover every worker identity.'
Assert (-not (Test-WelaIisSaclCompliant @([pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 1; Flags = 66; Ordinary = $true }) $t)) 'Partial rights do not count.'
Assert (-not (Test-WelaIisSaclCompliant @([pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 9; Flags = 66; Ordinary = $false }) $t)) 'Conditional entries do not establish unconditional coverage.'
Reset
$script:acl[$webadmin] = @([pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 1; Flags = 0x50; Ordinary = $true })
$script:acl[$autogen] = @(
    [pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 9; Flags = 0x40; Ordinary = $true }
    [pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 1; Flags = 0x4A; Ordinary = $true }
    [pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 8; Flags = 0x52; Ordinary = $true }
)
$r = Configure -Control Sacl
Assert ($r.Errors -eq 0 -and $script:writes.Count -eq 0) 'Effective inherited and split entries already cover the file, registry key and subkeys.'
Assert ((Get-WelaIisMergedFlags 'Date, Time ,Cookie' @('Date', 'ClientIP')) -ceq 'Date,Time,Cookie,ClientIP') 'Flag merging trims, keeps and appends.'

# --- Backup, rollback and interrupted runs ------------------------------------------------------
Reset
$noWrite = Invoke-WelaIisAuditing
$script:response = 'n'
$declined = Configure -Prompt
Assert (-not $script:storage.Count -and -not $script:backups) 'Audit and a declined Configure create no backup.'
$script:backupFails = $true
$r = Configure
Assert ($r.Errors -and -not $script:writes.Count -and -not $script:storage.Count) 'IIS backup failure also prevents Windows changes.'
Reset
$script:sharedConfig = $true
$r = Configure
Assert ($r.Errors -and -not $script:writes.Count) 'Unsupported shared IIS configuration prevents every change.'
Reset
$script:failStage = 'before'
$r = Configure
Assert ($r.Errors -and $script:writes.Count -eq 1 -and $script:writes[0] -eq 'backup') 'Storage failure after the AppCmd snapshot prevents all setting changes.'
Reset
$script:onBeforeSaved = {
    Assert ($script:writes.Count -eq 1 -and $script:writes[0] -eq 'backup') 'Both backups precede even the first Windows change.'
}
$r = Configure
$id = $r.BackupId
Assert ($id -cmatch $WelaIisBackupPattern -and $script:storage.Count -eq 2 -and (Printed "Restore -Backup $id")) 'One backup ID identifies the originals and the completed change record.'
$again = Configure
Assert (-not $again.BackupId -and $script:storage.Count -eq 2) 'Configure does not create a redundant backup.'
$before = $script:writes.Count
$script:response = ''
Assert (Restore-WelaIisBackup $id) 'The default answer declines Restore.'
Assert ($before -eq $script:writes.Count -and (Printed '^PROMPT: Restore these settings\? \(y/N\)') -and (Printed 'AppCmd restore stops IIS')) 'Restore warns and waits for explicit consent.'
Assert (Restore-WelaIisBackup $id -Auto) "Restore succeeds: $($script:out -join ' ')"
Assert ($script:masks[$fs] -eq 2 -and $script:masks[$reg] -eq 0 -and $script:precedence.State -eq 'NotConfigured') 'Windows masks, failure bits and an absent registry value are restored.'
Assert ($script:acl[$webadmin].Count -eq 0 -and $script:acl[$autogen].Count -eq 1 -and $script:acl[$autogen][0].Flags -eq 130) 'Only the original audit entries remain.'
Assert ($script:writes[$before] -eq 'restore' -and $script:writes[-1] -eq 'remove precedence' -and $script:iis.Server.selectiveLogging -eq 'LogError') 'IIS is restored before Windows policy and precedence last.'
$before = $script:writes.Count
Assert ((Restore-WelaIisBackup $id -Auto) -and $script:writes.Count -eq $before) 'Repeat Restore is a no-op and never stops IIS twice.'

Reset
$script:precedence = [pscustomobject]@{ State = 'Disabled'; Value = 0; Type = 'DWord' }
$r = Configure -Control AuditPolicy
Assert ($script:backups -eq 0 -and $script:storage.Count -eq 2) 'Policy-only runs do not create an AppCmd snapshot.'
Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and $script:precedence.Value -eq 0 -and $script:precedence.Type -eq 'DWord') 'A prior zero DWORD is preserved instead of deleting the value.'
Assert (-not (Printed 'AppCmd restore stops IIS')) 'Windows-only rollback does not require an IIS outage.'
Reset
$r = Configure
$script:iis.Server.selectiveLogging = 'LogSuccessful'
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before) 'Later changes to IIS block rollback before any changes.'
Assert ((Restore-WelaIisBackup $r.BackupId -Control AuditPolicy,Sacl -Auto) -and $script:masks[$reg] -eq 0 -and $script:writes -notcontains 'restore') 'Windows-only rollback works even if IIS has drifted.'
Reset
$r = Configure
$script:nativeConfig[$r.BackupId] += 'tampered'
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes -notcontains 'restore') 'Modified native backup is refused.'
Reset
$r = Configure
$script:acl[$webadmin] += [pscustomobject]@{ Sid = 'S-1-5-18'; Mask = 1; Flags = 64; Ordinary = $true }
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before) 'A later SACL edit blocks the whole restore, including IIS.'
Reset
$r = Configure
$script:masks[$fs] = 1
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before) 'A policy change affecting the failure bit is never overwritten.'
Reset
$r = Configure -Control AuditPolicy
$script:onPrompt = { $script:masks[$reg] = 3 }
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId) -and $script:writes.Count -eq $before) 'A setting that changes during confirmation is rechecked before its write.'
Reset
$r = Configure
$script:onPrompt = { $script:masks[$fs] = 2 }
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId) -and $script:writes.Count -eq $before -and (Printed 'plan changed during confirmation')) 'A changed Windows plan cancels the restore before stopping IIS.'
Reset
$r = Configure
$script:response = 'y'
Assert ((Restore-WelaIisBackup $r.BackupId) -and $script:writes -contains 'restore') 'Explicit confirmation restores a stable plan.'
Reset
$script:onBeforeSaved = { $script:acl[$webadmin] = @([pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 1; Flags = 64; Ordinary = $true }) }
$r = Configure -Control Sacl
Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and $script:acl[$webadmin].Count -eq 1) 'A concurrent fix by another administrator is excluded from the change record.'
Reset
$script:onBeforeSaved = { $script:acl[$webadmin] = @([pscustomobject]@{ Sid = 'S-1-5-18'; Mask = 1; Flags = 64; Ordinary = $true }) }
$r = Configure -Control Sacl
Assert ($r.Errors -eq 1 -and $script:acl[$webadmin].Count -eq 1) 'A stale SACL snapshot cannot authorize a new write.'
Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and $script:acl[$autogen].Count -eq 1) 'The successful part of a failed configuration can be restored.'
Reset
$r = Configure
$script:ignoreRestore = $true
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and (Printed 'verification failed') -and $script:masks[$reg] -eq 1) 'A silent native restore failure is detected before other groups change.'
Reset
$script:failStage = 'after'
$r = Configure
Assert ($r.Errors -and $script:storage.Count -eq 1 -and (Printed 'Originals retained')) 'Failure to save the final record does not lose the verified original.'
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto)) 'Interrupted runs require interactive review.'
Assert (-not (Restore-WelaIisBackup $r.BackupId) -and $script:writes -notcontains 'restore') 'An interrupted IIS write lacks a post-change fingerprint. Never blindly overwrite IIS.'
Assert ((Restore-WelaIisBackup $r.BackupId -Control AuditPolicy,Sacl) -and $script:masks[$reg] -eq 0) 'Windows settings matching the preapproved plan can be recovered after an interruption.'

# --- Application pool profiles ----------------------------------------------------------------
# A pool with loadUserProfile=true keeps its keys in HKU\<SID>\Software\Microsoft\ASP.NET.
$machineKeyRule = '8a02565f-8de3-49f1-a0cf-9e10a797632e'
Reset
$script:profiles = @([pscustomobject]@{ Sid = $profileSid; Account = 'IIS APPPOOL\Shop'; Loaded = $true })
$a = Invoke-WelaIisAuditing -Action Audit
$row = @($a.Plan.Sacl.Targets | Where-Object NativeName -CEQ $profileKey)
Assert ($a.Errors -eq 0 -and $row.Count -eq 1 -and $row[0].Status -ceq 'ChangeRequired' -and $row[0].Display -ceq "HKU\$profileSid\Software\Microsoft\ASP.NET (IIS APPPOOL\Shop)") 'A loaded pool profile with ASP.NET keys is a target.'
$r = Configure
Assert ($r.Errors -eq 0 -and $script:writes -contains "sacl:${profileKey}:9:66" -and (Rule $r.Rules $machineKeyRule).State -ceq 'Ready') 'The profile key gets the same audit entry as AutoGenKeys.'
# AppCmd restarts IIS, which unloads the pool profile.
$script:onRestore = { $script:profiles[0].Loaded = $false }
$before = $script:writes.Count
Assert (Restore-WelaIisBackup $r.BackupId -Auto) "Restore succeeds when IIS unloads the profile: $($script:out -join ' ')"
Assert ($script:writes[$before] -ceq "sacl:${profileKey}:9:66" -and $script:writes[$before + 1] -ceq 'restore' -and $script:writes[-1] -ceq 'remove precedence' -and $script:acl[$profileKey].Count -eq 0) 'The profile audit entry is restored before AppCmd restarts IIS, and precedence stays last.'
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before -and (Printed 'is not loaded or the backup target is invalid')) 'Restore does not guess the state of a profile that is not loaded.'
$script:profiles[0].Loaded = $true
$script:pools = @((Pool 'Shop' -Runtime ''))
Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before) 'A saved profile still resolves after switching the pool to No Managed Code.'

Reset
$script:profiles = @([pscustomobject]@{ Sid = $profileSid; Account = 'IIS APPPOOL\Shop'; Loaded = $false })
$a = Invoke-WelaIisAuditing -Action Audit
$row = @($a.Plan.Sacl.Targets | Where-Object NativeName -CEQ $profileKey)[0]
Assert ($a.Errors -eq 1 -and $row.Status -ceq 'NotLoaded' -and $row.Diagnostic -match 'IIS APPPOOL\\Shop' -and (Printed '\[NOT LOADED\] HKU\\') -and (((Rule $a.Rules $machineKeyRule).Missing -join ' ') -match 'user profile not loaded')) 'A pool profile that is not loaded is reported and fails Audit.'
$r = Configure
Assert ($r.Errors -ge 1 -and (Row $r $row.Display).Status -ceq 'Blocked' -and $script:writes -notcontains "sacl:${profileKey}:9:66" -and $script:writes -contains "sacl:${autogen}:9:66") 'Configure blocks the unloaded profile and configures the other targets.'

$offline = @(Get-WelaIisSaclTargets | Where-Object NativeName -ceq $profileKey)
Assert ($offline.Count -eq 1 -and $offline[0].Status -ceq 'Offline' -and $offline[0].Detail -match 'not loaded') 'The read-only SACL inventory must get Offline, never Absent, without attempting a registry read.'

# A profile belonging only to a No Managed Code pool must not block the
# classic ASP.NET audit, even if the account has a registered, unloaded hive.
Reset
$script:pools = @((Pool 'Shop' -Runtime ''), (Pool 'Unresolved' -Runtime ''))
$script:profiles = @([pscustomobject]@{ Sid = $profileSid; Loaded = $false })
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($a.Errors -eq 0 -and -not (Printed '\[NOT LOADED\]') -and $a.Plan.Sacl.Targets.Count -eq 2) 'No Managed Code pools add no profile warning or account lookup failure.'
$r = Configure
Assert ($r.Errors -eq 0 -and $script:writes -contains "sacl:$($autogen):9:66" -and $script:writes -notcontains "sacl:$($profileKey):9:66" -and (Rule $r.Rules $machineKeyRule).State -eq 'Ready') 'Native pools do not block configuration or introduce profile changes.'
$script:profiles[0].Loaded = $true
Assert (@(Get-WelaIisSaclTargets).Count -eq 2 -and -not $script:opened.Count) 'An unrelated or stale ASP.NET key in a native-only account is out of scope.'
$script:pools = @((Pool 'Shop' -Runtime 'v2.0'))
Assert (@(Get-WelaIisSaclTargets | Where-Object NativeName -ceq $profileKey).Count -eq 1) 'A legacy managed runtime still participates.'
$script:pools[0].ManagedRuntimeVersion = $null
Assert (@(Get-WelaIisSaclTargets | Where-Object NativeName -ceq $profileKey).Count -eq 1) 'An unknown runtime is never silently treated as No Managed Code.'

Reset
$customSid = 'S-1-5-21-111-222-333-1021'
$customKey = "USERS\$customSid\Software\Microsoft\ASP.NET"
$script:userSids['EXAMPLE\SvcWeb'] = $customSid
$script:pools = @(
    (Pool 'Native' SpecificUser 'EXAMPLE\SvcWeb' -Runtime ''),
    (Pool 'A' SpecificUser 'EXAMPLE\SvcWeb'),
    (Pool 'B' SpecificUser 'EXAMPLE\SvcWeb')
)
$script:profiles = @([pscustomobject]@{ Sid = $customSid; Loaded = $false })
$a = Invoke-WelaIisAuditing
$custom = @($a.Plan.Sacl.Targets | Where-Object NativeName -ceq $customKey)
Assert ($a.Errors -eq 1 -and $custom.Count -eq 1 -and $custom[0].Status -ceq 'NotLoaded' -and $custom[0].Account -ceq 'EXAMPLE\SvcWeb' -and -not $script:opened.Count) 'One offline target covers both pools using a custom domain account.'
$script:profiles[0].Loaded = $true
$custom = @(Get-WelaIisSaclTargets | Where-Object NativeName -ceq $customKey)
Assert ($custom.Count -eq 1 -and -not $custom[0].Status -and $script:opened.Count -eq 1 -and $script:disposed -eq 2) 'Shared account is queried once and the IIS API handle is released.'

Reset
$script:profiles = @([pscustomobject]@{ Sid = $customSid; Loaded = $true; Denied = $true }, [pscustomobject]@{ Sid = $profileSid; Loaded = $true })
$script:pools = @((Pool 'Shop' -Load $false))
Assert (@(Get-WelaIisSaclTargets).Count -eq 2 -and -not $script:opened.Count) 'Do not inspect unrelated users or pools with loadUserProfile disabled.'
$script:pools = @((Pool 'Shop'))
$script:profiles[1] = [pscustomobject]@{ Sid = $profileSid; Loaded = $true; Version = 'someComponent' }
Assert (@(Get-WelaIisSaclTargets).Count -eq 2 -and $script:opened -notcontains $customSid) 'A non-version subkey with matching value names is not a runtime key.'
$script:profiles[1] = [pscustomobject]@{ Sid = $profileSid; Loaded = $true; Values = @('AutoGenKeyCreationTime', 'AutoGenKeyFormat', 'AutoGenKeySetting') }
Assert (@(Get-WelaIisSaclTargets).Count -eq 2) 'Metadata and similar names are not key material.'
$script:profiles[1].Values = @('AutoGenKeyFormat', 'AutoGenKey')
Assert (@(Get-WelaIisSaclTargets).Count -eq 3) 'The exact legacy value also identifies an existing key.'
$script:profiles[1] = [pscustomobject]@{ Sid = $profileSid; Loaded = $true; Unload = $true }
Assert (@(Get-WelaIisSaclTargets | Where-Object Status -eq Offline).Count -eq 1) 'A profile that unloads during inspection stays unverified.'

Reset
$script:pools = @((Pool 'Shop'), (Pool 'ServiceA' NetworkService), (Pool 'ServiceB' LocalService), (Pool 'ServiceC' LocalSystem), (Pool 'Bad' SpecificUser 'DOMAIN\Unresolvable'))
$script:profiles = @(
    [pscustomobject]@{ Sid = 'S-1-5-20'; Loaded = $true; ChildDenied = $true }
    [pscustomobject]@{ Sid = 'S-1-5-19'; Loaded = $true; Denied = $true }
    [pscustomobject]@{ Sid = 'S-1-5-18'; Loaded = $false }
    [pscustomobject]@{ Sid = $profileSid; Loaded = $true }
)
$r = Configure -Control Sacl
Assert ($r.Errors -eq 4 -and @($r.Plan.Sacl.Targets | Where-Object Status -eq Unknown).Count -eq 3 -and (Printed 'pool ''Bad''')) 'Report denied parent/child keys and a failed identity lookup separately.'
Assert ($script:writes.Count -eq 3 -and $script:writes -contains "sacl:$($profileKey):9:66" -and $script:writes -contains "sacl:$($autogen):9:66" -and $script:writes -contains "sacl:$($webadmin):1:64") 'One bad profile never hides a healthy profile, HKLM or WinSxS.'
Assert ((Rule $r.Rules $machineKeyRule).State -ceq 'Missing' -and (Printed 'rules requiring it in ObjectName')) 'Uninspectable profiles do not earn Ready and the event path limitation is explained.'
$script:profiles[3] = [pscustomobject]@{ Sid = $profileSid; Loaded = $true; Values = @('AutoGenKeyCreationTime') }
$afterProfile = $script:acl[$profileKey]
$script:acl[$profileKey] = @([pscustomobject]@{ Sid = 'S-1-5-18'; Mask = 9; Flags = 66; Ordinary = $true })
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before -and (Printed 'post-change state')) 'A changed profile SACL blocks the entire restore before any write.'
$script:acl[$profileKey] = $afterProfile
$script:managerError = $true
$openedBeforeRestore = $script:opened.Count
Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and $script:acl[$profileKey].Count -eq 0 -and $script:opened.Count -eq $openedBeforeRestore) 'Restore checks the saved parent SACL without requiring IIS discovery or the original child values.'
Assert (-not @(Get-WelaIisSaclTargets -RestoreKeys @("$profileKey\Other", "USERS\$profileSid\Other", "USERS\S-1-5-18\Software\Microsoft\ASP.NET")).Count) 'Only the exact ASP.NET root of a loaded SID is a valid profile restore target.'

Reset
$script:managerError = $true
$r = Configure -Control Sacl
Assert ($r.Errors -eq 1 -and $script:writes.Count -eq 2 -and (Printed 'Cannot list IIS pool profiles')) 'API failure is visible without dropping HKLM and WinSxS.'
$script:listHku = 0
Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and $script:listHku -eq 0 -and $script:writes.Count -eq 4) 'An HKLM and WinSxS restore never enumerates profiles.'

Reset
$script:profiles = @([pscustomobject]@{ Sid = $profileSid; Loaded = $true })
$script:onPrompt = { $script:pools = @((Pool 'Shop' -Load $false)) }
$r = Configure -Prompt
Assert ($r.Errors -eq 1 -and $script:writes.Count -eq 0 -and (Printed 'Cannot confirm the planned IIS profile target')) 'A stale profile selection is rejected before policy, IIS or SACL changes.'

# --- Recommended DFIR logging (DfirLogging) ---------------------------------------------------
$dfirFields = 'BytesSent,BytesRecv,Host,ServerIP,ServerPort,Referer,ProtocolVersion,ComputerName'
$xffAdd = "/+siteDefaults.logFile.customFields.[logFieldName='X-Forwarded-For',sourceName='X-Forwarded-For',sourceType='RequestHeader']"
$iisLogs = 'Microsoft-IIS-Logging/Logs'
$configLog = 'Microsoft-IIS-Configuration/Operational'
function DfirScope($Report, $Id) { @($Report.Plan.Dfir.Scopes | Where-Object { $_.Id -ceq $Id })[0] }
function SectionIndex([string]$Text) { $script:out.IndexOf($Text) }

Reset
$script:iis.DefaultsCustom = @((Field 'X-Request-Id'))
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($a.Errors -eq 0 -and $a.Plan.Dfir.Status -ceq 'Read' -and $script:writes.Count -eq 0) 'Missing recommended settings are findings, not errors, and Audit writes nothing.'
Assert (((DfirScope $a 'Site defaults').Missing -join ',') -ceq "$dfirFields,X-Forwarded-For (custom field)") 'The site defaults lack every recommended field and the X-Forwarded-For custom field; ETW is already a target.'
Assert ((DfirScope $a "Site 'Default Web Site'").Status -ceq 'FollowsSiteDefaults' -and (DfirScope $a "Site 'Legacy'").Status -ceq 'ChangeRequired' -and (DfirScope $a "Site 'Legacy'").Diagnostic -notmatch 'X-Forwarded-For') 'A site with its own field list needs its own fields, but inherits the custom fields.'
Assert ((DfirScope $a "Event log $iisLogs").Status -ceq 'ChangeRequired' -and ((DfirScope $a "Event log $configLog").Missing -join ', ') -ceq 'enabled, maximum size 128 MB or more') 'Both IIS event logs are reported as disabled and too small.'
Assert (-not @($a.Rules | Where-Object { ($_.Missing -join ' ') -match 'BytesSent|ComputerName|X-Forwarded-For|IIS-Logging' }).Count -and -not @($a.Plan.W3c.Scopes | Where-Object { ($_.Missing -join ' ') -match 'BytesSent|X-Forwarded-For' }).Count) 'The recommended settings never appear in the rule prerequisites or the W3C scopes.'
$rules = SectionIndex 'Detection rules:'; $dfir = SectionIndex 'Recommended logging for investigations (DFIR):'
Assert ($rules -ge 0 -and $dfir -gt $rules -and (Printed '^\s+\[MISSING\] Site defaults: BytesSent, BytesRecv, Host, ServerIP, ServerPort, Referer, ProtocolVersion, ComputerName, X-Forwarded-For \(custom field\)$') -and (Printed '^\s+\[MISSING\] Site ''Default Web Site'': recheck X-Forwarded-For') -and (Printed "^\s+\[MISSING\] Event log $iisLogs\: enabled, maximum size 128 MB or more \(now disabled, maximum size 1 MB\)")) 'Audit prints the recommendations in their own section after the detection rules.'

# Only DfirLogging: the Kumade fields and request logging stay as they are.
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 0 -and -not $r.Aborted) "DfirLogging alone succeeds: $($script:out -join ' | ')"
Assert ($script:iis.Defaults.logExtFileFlags -ceq "Date,Time,Cookie,ClientIP,UriStem,HttpStatus,$dfirFields" -and $script:iis.Defaults.logTargetW3C -ceq 'ETW') 'Recommended fields are appended, Cookie and the field order are kept, and no Kumade field or File target is added.'
Assert (((@($script:iis.DefaultsCustom) | ForEach-Object { "$($_.logFieldName)=$($_.sourceType):$($_.sourceName)" }) -join ',') -ceq 'X-Request-Id=RequestHeader:X-Request-Id,X-Forwarded-For=RequestHeader:X-Forwarded-For') 'X-Forwarded-For is added as a request header custom field after the existing one.'
Assert ($script:iis.Sites[1].Explicit.logExtFileFlags -ceq "Date,Time,$dfirFields" -and $null -eq $script:iis.Sites[1].Custom -and $null -eq $script:iis.Sites[0].Custom -and -not $script:iis.Sites[0].Explicit.Count) 'Sites that inherit custom fields or fields keep inheriting them.'
Assert ($script:iis.Server.selectiveLogging -ceq 'LogError' -and $script:masks[$fs] -eq 2) 'Unselected groups are not changed.'
Assert ($script:writes -contains "appcmd:set config -section:system.applicationHost/sites /siteDefaults.logFile.logExtFileFlags:Date,Time,Cookie,ClientIP,UriStem,HttpStatus,$dfirFields $xffAdd /commit:apphost") 'Fields and the custom field are written in one appcmd call with the documented syntax.'
foreach ($name in @($iisLogs, $configLog)) {
    Assert ($script:eventLogs[$name].Enabled -and $script:eventLogs[$name].MaxSize -eq 128MB) "$name is enabled with 128 MB."
    Assert ((@($script:writes | Where-Object { $_ -like "wevtutil:sl $name *" }) -join ',') -ceq "wevtutil:sl $name /ms:$(128MB) /e:true") "$name is resized and enabled with one channel update."
}
Assert ($script:backups -eq 1 -and $script:writes[0] -eq 'backup') 'IIS is backed up before the first change.'
$saved = ConvertFrom-Json -InputObject $script:storage["$($r.BackupId).before"]
$logItem = @($saved.Items | Where-Object Key -ceq "EventLog:$iisLogs")
Assert ($logItem.Count -eq 1 -and $logItem[0].Group -ceq 'DfirLogging' -and $logItem[0].Before -ceq 'Enabled=False;MaxSize=1052672' -and $logItem[0].After -ceq "Enabled=True;MaxSize=$(128MB)" -and @($saved.Items | Where-Object Key -ceq 'IIS').Count -eq 1) 'The backup records the IIS snapshot and the exact event log settings.'
Assert ((Printed 'X-Forwarded-For\), referring pages') -and -not (Printed 'Security log volume')) 'DfirLogging warns about the personal data it adds.'
Assert ((Printed '^Recommended logging for investigations \(DFIR\) after the changes:') -and -not @($r.Plan.Dfir.Scopes).Where({ $_.Status -eq 'Unknown' }).Count) 'The result shows the recommended settings after the changes.'
$after = Get-WelaIisAuditPlan
Assert (Test-WelaIisControlComplete $after 'DfirLogging') 'Final verification accepts the recommended settings.'
Assert ((Rule $after.Rules 'kumade-sigma-scan-nemesiis').State -ceq 'Missing') 'DfirLogging does not claim to prepare the Kumade rules.'

$before = $script:writes.Count
$script:out.Clear()
$again = Configure -Control DfirLogging -Prompt
Assert ($again.Errors -eq 0 -and $script:writes.Count -eq $before -and (Printed 'Nothing to change') -and -not (Printed '^PROMPT')) 'A second DfirLogging run changes nothing and does not prompt.'

# Only DfirLogging changed IIS. Selecting W3cLogging must never restore its backup.
Assert (-not (Restore-WelaIisBackup $r.BackupId -Control W3cLogging -Auto) -and $script:writes.Count -eq $before -and (Printed 'no attempted changes')) 'W3cLogging cannot revert a DFIR-only configuration.'
Assert (Restore-WelaIisBackup $r.BackupId -Control DfirLogging -Auto) "Restore DfirLogging: $($script:out -join ' | ')"
Assert ($script:writes -contains 'restore' -and -not $script:eventLogs[$iisLogs].Enabled -and $script:eventLogs[$iisLogs].MaxSize -eq 1052672 -and -not $script:eventLogs[$configLog].Enabled) 'Selecting DfirLogging restores the IIS snapshot and the original event log settings.'
Assert ($script:writes -contains "wevtutil:sl $iisLogs /ms:1052672 /e:false" -and (Printed 'DfirLogging / IIS')) 'Restore disables and resizes the log together and names the control that changed IIS.'
$before = $script:writes.Count
Assert ((Restore-WelaIisBackup $r.BackupId -Control DfirLogging -Auto) -and $script:writes.Count -eq $before) 'A repeat restore is a no-op.'

# A W3C-only backup, including a receipt written before DfirLogging existed.
Reset
$r = Configure -Control W3cLogging
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Control DfirLogging -Auto) -and $script:writes.Count -eq $before) 'DfirLogging cannot restore an unrelated AppCmd snapshot.'
$receipt = Read-WelaIisBackupFile $r.BackupId after
$receipt.PSObject.Properties.Remove('IisControls')
$script:storage["$($r.BackupId).after"] = ConvertTo-Json -InputObject $receipt -Compress -Depth 8
Assert (-not (Restore-WelaIisBackup $r.BackupId -Control DfirLogging -Auto) -and $script:writes.Count -eq $before) 'An older receipt cannot authorize a DFIR-only restore of IIS.'
Assert ((Restore-WelaIisBackup $r.BackupId -Control W3cLogging -Auto) -and $script:iis.Server.selectiveLogging -eq 'LogError') 'Older IIS backups are still restorable with W3cLogging.'

# Both selected, but the new DFIR work is confined to the Windows channels.
Reset
$null = Configure -Control DfirLogging
foreach ($log in $script:eventLogs.Values) { $log.Enabled = $false; $log.MaxSize = 1052672 }
$r = Configure -Control W3cLogging,DfirLogging
$receipt = Read-WelaIisBackupFile $r.BackupId after
Assert ($r.Errors -eq 0 -and ($receipt.IisControls -join ',') -ceq 'W3cLogging' -and $script:iis.Server.selectiveLogging -ceq 'LogAll') 'Only the control that actually changed IIS owns the AppCmd restore.'
Assert ((Restore-WelaIisBackup $r.BackupId -Control DfirLogging -Auto) -and -not $script:eventLogs[$iisLogs].Enabled -and $script:eventLogs[$configLog].MaxSize -eq 1052672) 'The DFIR event logs are restored.'
Assert ($script:writes -notcontains 'restore' -and $script:iis.Server.selectiveLogging -ceq 'LogAll') 'An event-log-only restore leaves IIS running and preserves W3cLogging.'
Assert ((Restore-WelaIisBackup $r.BackupId -Control W3cLogging -Auto) -and $script:iis.Server.selectiveLogging -ceq 'LogError') 'The W3C settings can still be restored separately.'

# The two channel properties move together. A failed command may leave the old
# state or report an error after the write. Both cases must permit rollback.
foreach ($committed in @($false, $true)) {
    Reset
    if ($committed) { $script:failLogReply = $iisLogs } else { $script:failLogWrite = $iisLogs }
    $r = Invoke-WelaIisAuditing -Action Configure -Auto
    Assert ($r.Errors -eq 1 -and $script:eventLogs[$iisLogs].Enabled -eq $committed -and $script:eventLogs[$configLog].Enabled) 'A failed channel update is reported and the other channel is configured.'
    $script:failLogWrite = $script:failLogReply = $null
    Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and $script:eventLogs[$iisLogs].MaxSize -eq 1052672 -and -not $script:eventLogs[$configLog].Enabled -and $script:masks[$reg] -eq 0) 'A full rollback survives a failed channel update.'

    Reset
    $r = Configure -Control DfirLogging
    if ($committed) { $script:failLogReply = $iisLogs } else { $script:failLogWrite = $iisLogs }
    Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto)) 'A failed restore reports the error.'
    $script:failLogWrite = $script:failLogReply = $null
    Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and -not $script:eventLogs[$iisLogs].Enabled -and $script:eventLogs[$iisLogs].MaxSize -eq 1052672) 'A retry finishes restoring the original event log settings.'
    Assert (@($script:writes | Where-Object { $_ -eq 'restore' }).Count -eq 1) 'Retry does not restart IIS a second time.'
}

Reset
$r = Configure -Control DfirLogging
$script:eventLogs[$iisLogs].Enabled = $false
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before) 'An administrator disabling a log is not mistaken for an intermediate WELA state.'
$refused = $false
try { Set-WelaIisEventLogText $iisLogs 'Enabled=False;MaxSize=1052672' "Enabled=True;MaxSize=$(128MB)" } catch { $refused = $_ -match 'changed before the write' }
Assert ($refused -and $script:writes.Count -eq $before) 'A concurrent change between preflight and write is not overwritten.'

Reset
$r = Configure -Control AuditPolicy,DfirLogging
Assert ((Restore-WelaIisBackup $r.BackupId -Control AuditPolicy,Sacl -Auto) -and $script:writes -notcontains 'restore' -and $script:eventLogs[$iisLogs].Enabled -and $script:masks[$reg] -eq 0) 'A Windows auditing restore leaves IIS and the IIS event logs alone.'
$script:eventLogs[$configLog].MaxSize = 64MB
$before = $script:writes.Count
Assert (-not (Restore-WelaIisBackup $r.BackupId -Auto) -and $script:writes.Count -eq $before -and (Printed 'post-change state')) 'A later event log change blocks the whole restore before any write.'

# Every group together: the Kumade fields come first, the recommended fields after them.
Reset
$script:iis.Defaults.logTargetW3C = 'File'
$script:eventLogs[$configLog] = @{ Exists = $true; Enabled = $false; MaxSize = 256MB }
$script:eventLogs[$iisLogs] = @{ Exists = $true; Enabled = $true; MaxSize = 1052672 }
$script:iis.Sites[0].Custom = @((Field 'X-Test'))
$a = Invoke-WelaIisAuditing -Action Audit
Assert ((DfirScope $a "Site 'Default Web Site'").Status -ceq 'ChangeRequired' -and ((DfirScope $a "Site 'Default Web Site'").Missing -join ',') -ceq "$dfirFields,X-Forwarded-For (custom field),logTargetW3C includes ETW") 'A site with its own custom fields needs X-Forwarded-For itself.'
Assert (((DfirScope $a "Event log $configLog").Missing -join ',') -ceq 'enabled' -and ((DfirScope $a "Event log $iisLogs").Missing -join ',') -ceq 'maximum size 128 MB or more') 'Each event log reports only what it lacks.'
$allControls = @('AuditPolicy', 'Sacl', 'W3cLogging', 'DfirLogging')
$r = Configure -Control $allControls
Assert ($r.Errors -eq 0 -and @($r.Rules | Where-Object State -ne 'Ready').Count -eq 0) "Configuring every group succeeds: $($script:out -join ' | ')"
Assert ((Printed "^  - Event log $iisLogs\: raise the maximum size to 128 MB \(now enabled, maximum size 1 MB\)$") -and (Printed "^  - Event log $configLog\: enable \(now disabled, maximum size 256 MB\)$")) 'The plan names only the event log changes that are needed.'
Assert ($script:iis.Defaults.logExtFileFlags -ceq "Date,Time,Cookie,ClientIP,UriStem,HttpStatus,UriQuery,HttpSubStatus,Win32Status,Method,UserName,UserAgent,TimeTaken,$dfirFields" -and $script:iis.Defaults.logTargetW3C -ceq 'File,ETW') 'Both field sets are merged and File keeps its place before ETW.'
Assert ((@($script:iis.Sites[0].Custom) | ForEach-Object logFieldName) -join ',' -ceq 'X-Test,X-Forwarded-For' -and $null -eq $script:iis.Sites[1].Custom) 'X-Forwarded-For is added to the site with its own list, which keeps its field; the inheriting site is left alone.'
Assert ($script:eventLogs[$configLog].MaxSize -eq 256MB -and $script:eventLogs[$configLog].Enabled -and $script:writes -notcontains "wevtutil:sl $configLog /ms:$(128MB)" -and $script:writes -notcontains "wevtutil:sl $iisLogs /e:true") 'A larger log is never shrunk, and an enabled log is only resized.'
Assert ($script:backups -eq 1 -and @($r.Results | Where-Object { $_.Id -ceq 'Site defaults (recommended fields)' -and $_.Status -eq 'Applied' }).Count -eq 1 -and (Row $r 'Site defaults').Status -eq 'Applied') 'One AppCmd backup covers both W3C groups, which report separate results.'
Assert (((Read-WelaIisBackupFile $r.BackupId after).IisControls -join ',') -ceq 'W3cLogging,DfirLogging') 'Both actual IIS writers are recorded once.'
Assert (Test-WelaIisControlComplete (Get-WelaIisAuditPlan) 'DfirLogging') 'Everything recommended is in place.'
$before = $script:writes.Count
$again = Configure -Control $allControls
Assert ($again.Errors -eq 0 -and $script:writes.Count -eq $before) 'The full configuration is idempotent.'
Assert ((Restore-WelaIisBackup $r.BackupId -Auto) -and -not $script:eventLogs[$configLog].Enabled -and $script:eventLogs[$configLog].MaxSize -eq 256MB -and $script:eventLogs[$iisLogs].Enabled -and $script:eventLogs[$iisLogs].MaxSize -eq 1052672) 'A full restore returns each event log to its exact original state.'

# The plan lists the recommended changes before confirmation, and declining changes nothing.
Reset
$script:response = 'n'
$script:iis.Sites[0].Custom = @((Field 'X-Test'))
$r = Configure -Prompt -Control DfirLogging
Assert ($r.Aborted -and $script:writes.Count -eq 0 -and -not $script:storage.Count) 'Declining DfirLogging changes nothing and creates no backup.'
Assert ((Printed "^  - IIS Site 'Default Web Site': add X-Forwarded-For \(custom field\) to its own settings") -and (Printed "^  - IIS Site 'Legacy': add $($dfirFields.Replace(',', ', ')) to its own settings")) 'For a site, the plan lists only what is written to the site itself.'
Assert ((Printed "^  - IIS Site defaults: add BytesSent, .*X-Forwarded-For \(custom field\) \(other log fields and custom fields are kept\)") -and (Printed "^  - Event log $iisLogs\: enable, raise the maximum size to 128 MB \(now disabled, maximum size 1 MB\)$") -and $script:out.IndexOf('PROMPT: Apply changes? (Y/n)') -gt (SectionIndex 'Planned changes:')) 'The plan names each recommended change before the prompt.'

Reset
$script:onPrompt = { $script:eventLogs[$iisLogs].Enabled = $true }
$r = Configure -Prompt -Control DfirLogging
Assert ($r.Errors -eq 1 -and $script:writes.Count -eq 0 -and (Row $r 'Backup').Detail -match 'changed during confirmation') 'An event log changed during confirmation stops all changes.'

# Unsupported settings are reported, not errors.
Reset
$script:iis.CustomSupported = $false
$script:iis.Defaults.Remove('logTargetW3C')
$a = Invoke-WelaIisAuditing -Action Audit
$old = DfirScope $a 'X-Forwarded-For (custom field) and logTargetW3C=ETW'
Assert ($a.Errors -eq 0 -and $old.Status -ceq 'Unsupported' -and (Printed '\[UNSUPPORTED\] X-Forwarded-For \(custom field\) and logTargetW3C=ETW: IIS 8.5 or later is required.') -and ((DfirScope $a 'Site defaults').Missing -join ',') -ceq $dfirFields) 'IIS 8.0 reports the custom field and ETW target as unsupported and still lists the fields.'
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 0 -and $script:iis.Defaults.logExtFileFlags -like "*,$dfirFields" -and -not @($script:writes | Where-Object { $_ -like '*customFields*' -or $_ -like '*logTargetW3C*' }).Count) 'IIS 8.0 gets the fields only.'
Assert (-not (Printed '^\[UNSUPPORTED\]|^\[ERROR\]')) 'Configure does not repeat unsupported settings as results.'

Reset
$script:iis.Mode = 'CentralW3C'
$script:iis.Central.logExtFileFlags = 'Date,Time,ServerIP'
$a = Invoke-WelaIisAuditing -Action Audit
Assert ((DfirScope $a 'X-Forwarded-For and the ETW copy').Status -ceq 'Unsupported' -and ((DfirScope $a 'Central W3C log').Missing -join ',') -ceq 'BytesSent,BytesRecv,Host,ServerPort,Referer,ProtocolVersion,ComputerName' -and -not (DfirScope $a 'Site defaults')) 'Central W3C logs get the fields, and the custom field and ETW copy are unsupported.'
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 0 -and $script:iis.Central.logExtFileFlags -ceq 'Date,Time,ServerIP,BytesSent,BytesRecv,Host,ServerPort,Referer,ProtocolVersion,ComputerName' -and -not @($script:writes | Where-Object { $_ -like '*customFields*' -or $_ -like '*siteDefaults*' -or $_ -like '*logTargetW3C*' }).Count) 'Central W3C logging gets only the missing fields, without duplicates.'

Reset
$script:iis.Mode = 'CentralBinary'
$a = Invoke-WelaIisAuditing -Action Audit
Assert ((DfirScope $a 'Recommended W3C settings').Status -ceq 'Unsupported' -and $a.Plan.Dfir.Status -ceq 'Read') 'Central binary logging makes the W3C recommendations unsupported, not unknown.'

Reset
$script:eventLogs[$iisLogs].Exists = $false
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($a.Errors -eq 0 -and (DfirScope $a "Event log $iisLogs").Status -ceq 'Unsupported' -and (Printed "\[UNSUPPORTED\] Event log $iisLogs\: This event log is not registered")) 'An unregistered channel is unsupported.'
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 0 -and -not @($script:writes | Where-Object { $_ -like "wevtutil:sl $iisLogs*" }).Count -and $script:eventLogs[$configLog].Enabled) 'An unregistered channel is skipped and the other log is configured.'

Reset
$script:eventLogFails = $true
$a = Invoke-WelaIisAuditing -Action Audit
Assert ($a.Errors -eq 1 -and $a.Plan.Dfir.Status -ceq 'Unknown' -and (Printed "\[UNKNOWN\] Event log $configLog\: The event log settings could not be read: Access is denied")) 'An unreadable event log fails Audit.'
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 2 -and $script:iis.Defaults.logExtFileFlags -like "*,$dfirFields" -and -not @($script:writes | Where-Object { $_ -like 'wevtutil:*' }).Count) 'Unreadable event logs are errors, and the IIS settings are still applied.'

# X-Forwarded-For: an equivalent source counts, a different source under the name is left alone.
Reset
$script:iis.DefaultsCustom = @((Field 'ClientAddress' 'HTTP_X_FORWARDED_FOR' 'ServerVariable'))
$a = Invoke-WelaIisAuditing -Action Audit
Assert (((DfirScope $a 'Site defaults').Missing -join ',') -notmatch 'X-Forwarded-For') 'The HTTP_X_FORWARDED_FOR server variable under any name already logs the header.'
Reset
$script:iis.DefaultsCustom = @((Field 'X-Forwarded-For' 'REMOTE_ADDR' 'ServerVariable'))
$a = Invoke-WelaIisAuditing -Action Audit
$c = DfirScope $a 'X-Forwarded-For in Site defaults'
Assert ($a.Errors -eq 1 -and $c.Status -ceq 'Blocked' -and $c.Diagnostic -match "ServerVariable 'REMOTE_ADDR'" -and (Printed '\[BLOCKED\] X-Forwarded-For in Site defaults')) 'A custom field named X-Forwarded-For with another source is blocked.'
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 1 -and (Row $r 'X-Forwarded-For in Site defaults').Status -ceq 'Blocked' -and @($script:iis.DefaultsCustom).Count -eq 1 -and $script:iis.Defaults.logExtFileFlags -like "*,$dfirFields") 'WELA keeps the conflicting custom field and still adds the fields.'
foreach ($aliasFirst in @($false, $true)) {
    Reset
    $fields = @((Field 'X-Forwarded-For' 'REMOTE_ADDR' 'ServerVariable'), (Field 'X-Client-Address' 'X-Forwarded-For'))
    if ($aliasFirst) { [array]::Reverse($fields) }
    $script:iis.DefaultsCustom = $fields
    $a = Invoke-WelaIisAuditing -Action Audit
    Assert ($a.Errors -eq 1 -and (DfirScope $a 'X-Forwarded-For in Site defaults').Status -ceq 'Blocked') 'An alias cannot hide a conflicting X-Forwarded-For column in either order.'
    $r = Configure -Control DfirLogging
    Assert ($r.Errors -eq 1 -and $script:iis.DefaultsCustom.Count -eq 2 -and -not @($script:writes | Where-Object { $_ -like '*customFields*' }).Count) 'Configure preserves both the alias and conflicting field.'
}
Reset
$script:iis.Sites[0].Custom = @((Field 'IP' 'HTTP_X_FORWARDED_FOR' 'ServerVariable'), (Field 'x-forwarded-for' 'X-Real-IP'))
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 1 -and (Row $r "X-Forwarded-For in Site 'Default Web Site'").Status -ceq 'Blocked') 'A server-variable alias cannot mask a site-local conflict.'
Assert ((Get-WelaIisXffState @((Field 'X-Forwarded-For' 'HTTP_X_FORWARDED_FOR' 'ServerVariable'))) -ceq 'Present') 'The canonical name can hold the correct server variable.'

# An identical local list only becomes visible after the defaults change.
Reset
$script:iis.DefaultsCustom = @((Field 'X-Test'))
$script:iis.Sites[0].Custom = @((Field 'X-Test'))
$r = Configure -Control DfirLogging -Prompt
Assert ($r.Errors -eq 0 -and ((@($script:iis.Sites[0].Custom) | ForEach-Object logFieldName) -join ',') -ceq 'X-Test,X-Forwarded-For') 'One run updates a matching independent list without replacing its fields.'
Assert ((Printed 'Recheck 2 site\(s\)') -and $null -eq $script:iis.Sites[1].Custom -and $script:backups -eq 1) 'The plan explains the conditional checks. Inherited settings stay inherited.'
$before = $script:writes.Count
$r = Configure -Control DfirLogging
Assert ($r.Errors -eq 0 -and $script:writes.Count -eq $before) 'A second run needs no writes or new backup.'

# Helpers.
Assert ((Get-WelaIisXffState @()) -ceq 'Missing' -and (Get-WelaIisXffState @([pscustomobject]@{ logFieldName = 'xff'; sourceName = 'x-forwarded-for'; sourceType = 'RequestHeader' })) -ceq 'Present') 'The request header matches without regard to case.'
Assert ((Get-WelaIisXffState @([pscustomobject]@{ logFieldName = 'x-forwarded-for'; sourceName = 'X-Real-IP'; sourceType = 'RequestHeader' })) -like 'Conflict:*') 'The unique field name is compared without regard to case.'
Assert ((ConvertTo-WelaIisEventLogText ([pscustomobject]@{ Enabled = $false; MaxSize = 102400000 })) -ceq 'Enabled=False;MaxSize=102400000') 'Sizes that are not 64 KB multiples are kept exactly.'
$s = Get-WelaIisEventLogScope $WelaIisEventLogs[1] ([pscustomobject]@{ Exists = $true; Enabled = $true; MaxSize = 128MB })
Assert ($s.Status -ceq 'AlreadyCompliant' -and $s.After -ceq "Enabled=True;MaxSize=$(128MB)") 'An enabled 128 MB log is compliant.'
foreach ($bad in @('Enabled=true;MaxSize=1', 'Enabled=True;MaxSize=0', 'Enabled=True;MaxSize=1;x', "Enabled=True;MaxSize=1`n")) {
    $threw = $false
    try { Set-WelaIisEventLogText $configLog $bad } catch { $threw = $true }
    Assert $threw "Invalid event log state '$bad' is refused."
}
foreach ($key in @('EventLog:Security', 'EventLog:microsoft-iis-logging/logs', 'IIS')) {
    $threw = $false
    try { $null = Get-WelaIisEventLogDefinition $key } catch { $threw = $true }
    Assert $threw "Backup key $key cannot choose a channel."
}
Assert ((Get-WelaIisDfirArguments 'logFile' ([pscustomobject]@{ logExtFileFlags = 'Date, Time'; logTargetW3C = 'File' }) @('Host', 'logTargetW3C includes ETW', 'X-Forwarded-For (custom field)')) -join ' ' -ceq "/logFile.logExtFileFlags:Date,Time,$dfirFields /logFile.logTargetW3C:File,ETW /+logFile.customFields.[logFieldName='X-Forwarded-For',sourceName='X-Forwarded-For',sourceType='RequestHeader']") 'Site arguments use the appcmd syntax verified on IIS 10.'

[Console]::WriteLine("PASS: $script:assertions IIS auditing assertions.")
exit 0
