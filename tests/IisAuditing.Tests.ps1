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
        Sites = @([ordered]@{ Name = 'Default Web Site'; Explicit = [ordered]@{} }, [ordered]@{ Name = 'Legacy'; Explicit = [ordered]@{ logExtFileFlags = 'Date,Time' } })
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
        if ($a -like '*applicationHost/sites*/config:*') { return "<appcmd><CONFIG><system.applicationHost-sites><site name=""x"" id=""9""><logFile logFormat=""IIS"" /></site><siteDefaults><logFile $(Attr $script:iis.Defaults) /></siteDefaults></system.applicationHost-sites></CONFIG></appcmd>" }
        if ($a -like '*applicationHost/sites*') { return '<appcmd><CONFIG><system.applicationHost-sites>' + (@($script:iis.Sites | ForEach-Object { "<site name=""$($_.Name)"">" + $(if ($_.Explicit.Count) { "<logFile $(Attr $_.Explicit) />" }) + '</site>' }) -join '') + '<siteDefaults><logFile logFormat="W3C" /></siteDefaults></system.applicationHost-sites></CONFIG></appcmd>' }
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
    if ($a -like '*system.applicationHost/sites*') { foreach ($v in $values) { Assert ($v.Name -like 'siteDefaults.logFile.*') 'siteDefaults only.'; $script:iis.Defaults[$v.Name.Substring(21)] = $v.Value } }
    elseif ($Arguments[1] -eq 'site') { $site = @($script:iis.Sites | Where-Object { $_.Name -ceq $Arguments[2] }); Assert ($site.Count -eq 1) 'Known site.'; foreach ($v in $values) { $site[0].Explicit[$v.Name.Substring(8)] = $v.Value } }
    elseif ($a -like '*system.applicationHost/log*') { foreach ($v in $values) { $script:iis.Central[$v.Name.Substring(18)] = $v.Value } }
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

[Console]::WriteLine("PASS: $script:assertions IIS auditing assertions.")
exit 0
