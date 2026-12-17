# End-to-end audit-iis and configure-iis test for a disposable GitHub-hosted Windows runner. It installs IIS with
# ASP.NET 4.x, removes the prerequisites, runs the public Audit/Configure commands, collects the
# Security 4663 events and W3C log line the rules read, and restores everything it changed.
param([switch]$AllowDisposableAuditWrite)
$ErrorActionPreference = 'Stop'
if (-not $AllowDisposableAuditWrite -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Explicit opt-in on a disposable GitHub-hosted Windows runner is required.' }
$wela = Join-Path (Split-Path $PSScriptRoot -Parent) 'WELA.ps1'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($wela, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($assignment in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $node.Left.VariablePath.UserPath -like 'WelaIis*' }, $false)) { . ([scriptblock]::Create($assignment.Extent.Text)) }
foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($node.Name -like '*WelaIis*' -or $node.Name -like '*WelaProtectedBackupFile' -or $node.Name -in 'Enable-WelaPrivilege','Get-WelaBackupDirectory') }, $false)) { . ([scriptblock]::Create($definition.Extent.Text)) }

$engine = (Get-Process -Id $PID).Path; $count = 0; $failure = $null; $cleanupErrors = @()
$root = Join-Path $env:RUNNER_TEMP ('wela-iis-auditing-' + [guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory $root
$fs = $WelaIisFileSystemGuid; $reg = $WelaIisRegistryGuid
$appcmd = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'; $apphost = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
$backupRoot = Join-Path $env:SystemRoot 'System32\inetsrv\backup'
function Assert($Value, $Message) { if (-not $Value) { throw $Message }; $script:count++ }
function Save($Name, $Value) { ConvertTo-Json -InputObject $Value -Depth 10 | Set-Content -LiteralPath (Join-Path $root $Name) -Encoding UTF8 }
function Restore-FixtureConfig([byte[]]$Bytes) {
    # IIS sometimes still holds applicationHost.config immediately after AppCmd exits.
    # Retry only Windows sharing/lock violations, for at most five seconds.
    for ($attempt = 0; ; $attempt++) {
        try { [IO.File]::WriteAllBytes($apphost, $Bytes); return }
        catch {
            $cause = $_.Exception.GetBaseException()
            if ($attempt -ge 50 -or $cause -isnot [IO.IOException] -or ($cause.HResult -band 0xffff) -notin @(32, 33)) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
}
function Native([string]$File, [string[]]$Arguments, [int[]]$Codes = @(0)) {
    $prior = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; $global:LASTEXITCODE = $null
    $out = @(& $File @Arguments 2>&1); $code = $global:LASTEXITCODE; $ErrorActionPreference = $prior
    if ($code -notin $Codes) { throw "$File $($Arguments -join ' ') exited $code : $($out -join ' ')" }; $out -join "`n"
}
function SetMask([string]$Guid, [int]$Mask) { $null = Native 'auditpol.exe' @('/set', "/subcategory:{$Guid}", $(if ($Mask -band 1) { '/success:enable' } else { '/success:disable' }), $(if ($Mask -band 2) { '/failure:enable' } else { '/failure:disable' })) }
function SaclText($Target) {
    $d = [Security.AccessControl.RawSecurityDescriptor]::new([WELA.IisNative]::ReadSacl($Target.NativeName, $Target.NativeType), 0)
    if (-not $d.SystemAcl) { return '' }
    (@($d.SystemAcl | ForEach-Object { $b = New-Object byte[] $_.BinaryLength; $_.GetBinaryForm($b, 0); [Convert]::ToBase64String($b) }) -join ',')
}
function WelaBackups { @(if (Test-Path -LiteralPath $backupRoot) { Get-ChildItem -LiteralPath $backupRoot -Directory -Filter 'WELA-*' | ForEach-Object Name }) }
Add-Type -TypeDefinition @'
public static class WelaIisFixturePipe {
 public static System.Threading.Tasks.Task<string> Read(System.IO.TextReader reader){return reader.ReadToEndAsync();}
}
'@
function Public([string]$Label, [string[]]$Arguments) {
    $command = if ($Arguments.Count) { 'configure-iis' } else { 'audit-iis' }
    $all = @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $wela, $command) + $Arguments
    foreach ($a in $all) { if ($a.Contains('"') -or $a.EndsWith('\') -or $a -match '[\x00-\x1f]') { throw 'Ambiguous fixture argument.' } }
    $info = [Diagnostics.ProcessStartInfo]::new(); $info.FileName = $engine; $info.Arguments = (@($all | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $stdout = [WelaIisFixturePipe]::Read($process.StandardOutput); $stderr = [WelaIisFixturePipe]::Read($process.StandardError)
        if (-not $process.WaitForExit(600000)) { throw 'Public command exceeded ten minutes.' }
        $null = [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 10000)
        $text = $stdout.Result + "`n" + $stderr.Result
        $text | Set-Content -LiteralPath (Join-Path $root "$Label.txt") -Encoding UTF8
        [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $text }
    } finally { if (-not $process.HasExited) { $process.Kill() }; $process.Dispose() }
}
function Events([int]$Id, [datetime]$Since, [scriptblock]$Match) {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $Id; StartTime = $Since } -ErrorAction SilentlyContinue | ForEach-Object {
        $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }; [pscustomobject]$d
    } | Where-Object $Match)
}
$null = Enable-WelaPrivilege -Privileges @('SeSecurityPrivilege')

# Hosted images ship IIS without the HTTP Logging role service. Audit it as shipped first.
$installed = Test-Path -LiteralPath $appcmd
$preModule = @()
if ($installed -and (Test-WelaIisWebService)) {
    $pre = Public 'preinstall-audit' @()
    $preLogging = Get-WelaIisW3cPlan
    $preDfir = Get-WelaIisDfirPlan $preLogging
    Assert ($pre.ExitCode -eq [int]($preLogging.Status -ne 'Read' -or $preDfir.Status -ne 'Read')) "Audit exits nonzero for blocked or unreadable logging: $($pre.Output)"
    $preModule = @($preLogging.Scopes | Where-Object { $_.Id -eq 'IIS HTTP Logging module' })
    if ($preModule.Count) { Assert ($pre.Output -match '\[BLOCKED\] IIS HTTP Logging module' -and $pre.Output -match '\[MISSING\] NemesIIS request rules') 'A missing HTTP Logging role service blocks the W3C rules.' }
}
$null = Native 'dism.exe' @('/online', '/enable-feature', '/all', '/norestart', '/featurename:IIS-WebServerRole', '/featurename:IIS-WebServer', '/featurename:IIS-HttpLogging', '/featurename:IIS-DefaultDocument', '/featurename:IIS-StaticContent', '/featurename:IIS-HttpErrors', '/featurename:IIS-ASPNET45') @(0, 3010)
Start-Service W3SVC
# ASP.NET creates AutoGenKeys for an application pool identity when the pool first starts.
try { $null = Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/' -TimeoutSec 60 } catch { Write-Host "Warm-up request: $_" }
# A pool that loads its user profile keeps its machine keys in that profile instead of AutoGenKeys.
$profilePool = 'WelaProfilePool'
$profileDir = Join-Path $env:SystemDrive 'inetpub\welaprofile'
$null = New-Item -ItemType Directory -Force -Path $profileDir
Set-Content -LiteralPath (Join-Path $profileDir 'key.aspx') -Encoding ASCII -Value '<%@ Page Language="C#" %><%= System.Web.Security.MachineKey.Protect(new byte[] { 1 }, "wela").Length %>'
$null = Native $appcmd @('add', 'apppool', "/name:$profilePool", '/managedRuntimeVersion:v4.0', '/processModel.loadUserProfile:true', '/processModel.idleTimeout:00:00:00')
$null = Native $appcmd @('add', 'app', '/site.name:Default Web Site', '/path:/welaprofile', "/physicalPath:$profileDir", "/applicationPool:$profilePool")
$profileSid = ([Security.Principal.NTAccount]::new("IIS APPPOOL\$profilePool")).Translate([Security.Principal.SecurityIdentifier]).Value
$profileTarget = "USERS\$profileSid\Software\Microsoft\ASP.NET"
function ProfileLoaded { [Microsoft.Win32.Registry]::Users.GetSubKeyNames() -contains $profileSid }
function StartProfilePool {
    # The first request can fail while ASP.NET compiles the page.
    $deadline = (Get-Date).AddSeconds(90)
    do {
        try { $null = Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/welaprofile/key.aspx' -TimeoutSec 60 } catch { Start-Sleep -Seconds 3 }
        $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$profileSid\Software\Microsoft\ASP.NET\4.0.30319.0")
        if ($key) { $ready = $key.GetValueNames() -contains 'AutoGenKeyV4'; $key.Close(); if ($ready) { return } }
    } while ((Get-Date) -lt $deadline)
    throw "IIS did not load the profile of $profilePool with ASP.NET keys."
}
function StopProfilePool {
    $null = Native $appcmd @('stop', 'apppool', "/apppool.name:$profilePool")
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline -and (ProfileLoaded)) { Start-Sleep -Seconds 3 }
}
function SetFixtureRuntime([string]$Runtime) {
    $manager = New-WelaIisServerManager
    try {
        $manager.ApplicationPools[$profilePool].ManagedRuntimeVersion = $Runtime
        $manager.CommitChanges()
    } finally { $manager.Dispose() }
}

# Reuse a real registered profile so the old check would block this audit.
# Complete this scenario before the backup and restore assertions below.
StartProfilePool
StopProfilePool
if (-not (ProfileLoaded)) {
    Assert (Test-WelaIisRegisteredProfile $profileSid) 'The idle test identity has a registered profile.'
    try {
        SetFixtureRuntime ''
        $native = Public 'audit-no-managed-code' @()
        Assert ($native.ExitCode -eq 0 -and -not $native.Output.Contains($profileSid) -and $native.Output -notmatch '\[NOT LOADED\]') "A No Managed Code pool should not block audit: $($native.Output)"
        Assert (-not (ProfileLoaded)) 'The native pool profile stayed unloaded.'
    } finally { SetFixtureRuntime 'v4.0' }
} else { Write-Host "SKIP: the test profile remained loaded." }
$null = Native $appcmd @('start', 'apppool', "/apppool.name:$profilePool")
StartProfilePool
function SiteDefaultFlags { ConvertTo-WelaIisFlagList ([xml](Native $appcmd @('list', 'config', '-section:system.applicationHost/sites', '/config:*', '/xml'))).SelectSingleNode('//siteDefaults/logFile').GetAttribute('logExtFileFlags') }
function SiteDefaultLog { ([xml](Native $appcmd @('list', 'config', '-section:system.applicationHost/sites', '/config:*', '/xml'))).SelectSingleNode('//siteDefaults/logFile') }
function LogText([string]$Name) { ConvertTo-WelaIisEventLogText (Read-WelaIisEventLog $Name) }
function SetLog([string]$Name, [string]$Text) { Set-WelaIisEventLogText $Name $Text (LogText $Name) }
$logNames = @($WelaIisEventLogs | ForEach-Object Name)
$store = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WELA-IisAuditing'
function StoreFiles { @(if (Test-Path -LiteralPath $store) { Get-ChildItem -LiteralPath $store -File | ForEach-Object Name }) }
$originalStore = @(StoreFiles)
$originalHost = [IO.File]::ReadAllBytes($apphost)
# The IIS channels exist once IIS (with HTTP Logging) is installed. Record them, then own their start state.
$originalLogs = @{}
foreach ($name in $logNames) {
    Assert ((Read-WelaIisEventLog $name).Exists) "$name is registered after installing IIS."
    $originalLogs[$name] = LogText $name
}
$originalMasks = @{ $fs = Get-WelaIisAuditPolicyMask -Guid $fs; $reg = Get-WelaIisAuditPolicyMask -Guid $reg }
$originalPrecedence = Get-WelaIisPrecedence
Assert ($originalPrecedence.State -ne 'Unknown') 'The original precedence value is one the fixture can restore.'
$originalBackups = @(WelaBackups)
$targets = @(Get-WelaIisSaclTargets)
$unavailable = @($targets | Where-Object Status)
Assert ($unavailable.Count -eq 0) "The native fixture needs readable targets: $($unavailable.Detail -join ', ')"
$originalSacl = @{}; $originalDacl = @{}; $originalAuditEntries = @{}
foreach ($t in $targets) {
    $originalAuditEntries[$t.NativeName] = SaclText $t
    $originalSacl[$t.NativeName] = [Convert]::ToBase64String([WELA.IisNative]::ReadSacl($t.NativeName, $t.NativeType))
    if ($t.Kind -eq 'FileSystem') { $originalDacl[$t.NativeName] = (Get-Acl -LiteralPath $t.NativeName).GetSecurityDescriptorSddlForm('Owner, Group, Access') }
}
Save 'original.json' @{ PreinstalledIis = $installed; PreinstallModuleScope = $preModule; EventLogs = $originalLogs; Masks = $originalMasks; Precedence = $originalPrecedence; Targets = $targets; Descriptors = $originalSacl; Dacls = $originalDacl; Engine = $PSVersionTable.PSVersion.ToString(); Build = [Environment]::OSVersion.Version.ToString(); Commit = $env:GITHUB_SHA }
Assert (@($targets | Where-Object Kind -eq 'FileSystem').Count -ge 1) 'The component store holds at least one aspnet_webadmin default.aspx.'
$autogen = @($targets | Where-Object NativeName -like 'MACHINE\*')
Assert (@($targets | Where-Object { $_.NativeName -eq $profileTarget -and $_.Loaded }).Count -eq 1) 'The loaded profile of a pool with loadUserProfile=true is a target.'
# Exercise real .NET ACEs in memory without adding a conditional entry to a system object.
$everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$callback = [Security.AccessControl.CommonAce]::new([Security.AccessControl.AceFlags]0x40, [Security.AccessControl.AceQualifier]::SystemAudit, 1, $everyone, $true, $null)
Assert (-not (ConvertTo-WelaIisAceRows @($callback)).Ordinary) 'A callback audit ACE is not treated as unconditional.'
try {
    # A pre-existing failure bit must survive configure and restore. Test both an
    # absent precedence value and a disabled DWORD across the two engines.
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        Remove-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue
    } else { Set-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -Value 0 -Type DWord }
    $beforePrecedence = Get-WelaIisPrecedence
    Assert ($beforePrecedence.State -eq $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'NotConfigured' } else { 'Disabled' })) 'The fixture owns its initial policy precedence.'
    SetMask $fs 2; SetMask $reg 0
    foreach ($name in $logNames) { SetLog $name 'Enabled=False;MaxSize=1052672' }
    # IIS defaults already log ServerIP, BytesSent, BytesRecv, ServerPort and Referer. Start without them.
    $null = Native $appcmd @('set', 'config', '-section:system.applicationHost/sites', '/siteDefaults.logFile.logExtFileFlags:Date,Time,ClientIP,UriStem,HttpStatus', '/siteDefaults.logFile.logTargetW3C:File', '/commit:apphost')
    # Set the application first, so its local override remains when the server is
    # changed to the same value. Equal effective values cannot prove inheritance.
    $null = Native $appcmd @('set', 'config', 'Default Web Site/', '-section:system.webServer/httpLogging', '/selectiveLogging:LogError', '/commit:apphost')
    $null = Native $appcmd @('set', 'config', '-section:system.webServer/httpLogging', '/selectiveLogging:LogError', '/commit:apphost')
    $fixture = [xml]([IO.File]::ReadAllText($apphost))
    $fixtureHash = (Get-FileHash -LiteralPath $apphost).Hash
    Assert ($null -ne $fixture.SelectSingleNode("//location[@path='Default Web Site' or @path='Default Web Site/']/system.webServer/httpLogging[@selectiveLogging='LogError']")) 'The application has an explicit override matching the server.'

    $audit = Public 'audit' @()
    Assert ($audit.ExitCode -eq 0 -and $audit.Output -match '\[MISSING\] File System success auditing' -and $audit.Output -match '\[MISSING\] Site defaults: UriQuery, HttpSubStatus, Win32Status, Method, UserName, UserAgent, TimeTaken') "Audit reports what is missing: $($audit.Output)"
    Assert ((Get-WelaIisAuditPolicyMask -Guid $fs) -eq 2 -and ((SiteDefaultFlags) -join ',') -ceq 'Date,Time,ClientIP,UriStem,HttpStatus' -and @(WelaBackups).Count -eq $originalBackups.Count) 'Audit changes nothing.'
    Assert ($audit.Output -match '(?m)^\s+\[MISSING\] Site defaults: BytesSent, BytesRecv, Host, ServerIP, ServerPort, Referer, ProtocolVersion, ComputerName, X-Forwarded-For \(custom field\), logTargetW3C includes ETW\s*$' -and $audit.Output -match '\[MISSING\] Event log Microsoft-IIS-Logging/Logs: enabled, maximum size 128 MB or more' -and $audit.Output -match '\[MISSING\] Event log Microsoft-IIS-Configuration/Operational') "Audit lists the recommended DFIR logging separately: $($audit.Output)"
    Assert ($audit.Output.IndexOf('Recommended logging for investigations (DFIR):') -gt $audit.Output.IndexOf('Detection rules:') -and (LogText $logNames[0]) -ceq 'Enabled=False;MaxSize=1052672') 'The DFIR section follows the rules, and Audit changes no event log.'

    $configure = Public 'configure' @('-Auto')
    Assert ($configure.ExitCode -eq 0 -and $configure.Output -notmatch '\[ERROR\]') "Configure succeeds: $($configure.Output)"
    Assert ($configure.Output -match 'Additional verification:' -and $configure.Output -match 'Application overrides corrected: [1-9]' -and $configure.Output -match 'Failed: 0' -and $configure.Output -notmatch "Request logging for 'Default Web Site/'") 'The application override is summarized without repeating individual successes.'
    Assert (((Get-WelaIisAuditPolicyMask -Guid $fs) -band 1) -and ((Get-WelaIisAuditPolicyMask -Guid $reg) -band 1)) 'File System and Registry success auditing are enabled.'
    Assert ((Get-WelaIisPrecedence).State -eq 'Enabled') 'Subcategory audit policy takes precedence.'
    foreach ($t in $targets) {
        Assert (Test-WelaIisSaclCompliant @(Read-WelaIisSaclAces $t) $t) "Audit entry present on $($t.Display)."
        if ($t.Kind -eq 'FileSystem') { Assert ((Get-Acl -LiteralPath $t.NativeName).GetSecurityDescriptorSddlForm('Owner, Group, Access') -ceq $originalDacl[$t.NativeName]) "Owner and DACL unchanged on $($t.Display)." }
    }
    $flags = @(SiteDefaultFlags)
    foreach ($field in $WelaIisW3cFields) { Assert ($flags -contains $field) "Site defaults log $field." }
    Assert (([xml](Native $appcmd @('list', 'config', '-section:system.webServer/httpLogging', '/config:*', '/xml'))).SelectSingleNode('//*[@selectiveLogging]').GetAttribute('selectiveLogging') -ceq 'LogAll') 'Every request is logged.'
    Assert ((Read-WelaIisHttpLogging 'Default Web Site/').selectiveLogging -eq 'LogAll') 'The matching application override is fixed in the first run.'
    foreach ($field in $WelaIisDfirW3cFields) { Assert ($flags -contains $field) "Site defaults log the recommended field $field." }
    $defaultsLog = SiteDefaultLog
    Assert (@(ConvertTo-WelaIisFlagList $defaultsLog.GetAttribute('logTargetW3C')) -contains 'File' -and @(ConvertTo-WelaIisFlagList $defaultsLog.GetAttribute('logTargetW3C')) -contains 'ETW') 'The site defaults write W3C records to the file and to ETW.'
    Assert ($null -ne $defaultsLog.SelectSingleNode("customFields/add[@logFieldName='X-Forwarded-For' and @sourceName='X-Forwarded-For' and @sourceType='RequestHeader']")) 'The site defaults log the X-Forwarded-For request header.'
    foreach ($name in $logNames) { Assert ((LogText $name) -ceq "Enabled=True;MaxSize=$(128MB)") "$name is enabled with 128 MB." }
    Assert ($configure.Output -match '\[OK\] Site defaults \(recommended fields\)' -and $configure.Output -match '\[OK\] Event log Microsoft-IIS-Logging/Logs') 'Configure reports the recommended changes.'
    $newBackups = @(WelaBackups | Where-Object { $originalBackups -notcontains $_ })
    Assert ($newBackups.Count -eq 1 -and $configure.Output -match [regex]::Escape("appcmd restore backup $($newBackups[0])")) 'IIS configuration is backed up once and the restore command is printed.'
    $id = $newBackups[0]
    $store = Get-WelaBackupDirectory
    Assert (-not @(Get-ChildItem -LiteralPath $store -Filter "$id.*.pending").Count) 'Only complete records remain after Configure.'
    $list = Public 'list' @('-Action', 'ListBackups')
    Assert ($list.ExitCode -eq 0 -and $list.Output -match $id -and $configure.Output -match "Restore -Backup $id") 'The protected rollback record has the same ID as the IIS backup.'
    $saved = Read-WelaIisBackupFile $id before
    $receipt = Read-WelaIisBackupFile $id after
    Assert (($receipt.IisControls -join ',') -ceq 'W3cLogging,DfirLogging') 'The protected receipt identifies both controls that changed IIS.'
    $duplicateRejected = $false
    try { Write-WelaIisBackupFile $id before ([pscustomobject]@{ Id = 'duplicate' }) } catch { $duplicateRejected = $true }
    Assert ($duplicateRejected -and (Read-WelaIisBackupFile $id before).Id -ceq $id -and -not (Test-Path -LiteralPath (Join-Path $store "$id.before.pending"))) 'An existing original is never overwritten by another backup.'
    Assert ($saved.Id -ceq $id -and $receipt.Started -contains 'IIS' -and $receipt.Started -contains 'Precedence' -and $receipt.Started -contains 'Registry' -and $receipt.Started -contains 'FileSystem') 'Windows and IIS changes share a verified restore point.'
    foreach ($name in $logNames) { Assert ($receipt.Started -contains "EventLog:$name" -and @($saved.Items | Where-Object { $_.Key -ceq "EventLog:$name" -and $_.Before -ceq 'Enabled=False;MaxSize=1052672' }).Count -eq 1) "The restore point holds the original $name settings." }
    Assert (@($saved.Items | Where-Object Group -eq 'Sacl').Count -gt 0) 'The protected record contains SACL originals.'
    $after = Get-WelaIisAuditPlan
    Assert (@($after.Rules | Where-Object { $_.State -notin @('Ready', 'NotApplicable') }).Count -eq 0 -and $configure.Output -match '\[READY\] IIS2Bleed request rules') "Every applicable rule has its prerequisites: $(@($after.Rules | ForEach-Object { $_.Id + '=' + $_.State }) -join ', ')"

    $again = Public 'repeat' @('-Auto')
    Assert ($again.ExitCode -eq 0 -and $again.Output -match 'Nothing to change' -and $again.Output -notmatch '(?m)^\[OK\] ' -and @(WelaBackups).Count -eq $originalBackups.Count + 1) 'A second run is idempotent.'
    Assert ($again.Output -notmatch 'Additional verification:|Application request logging:') 'The repeat run reports no pending or completed application edits.'

    # Benign local evidence that the audit entries and fields produce what the rules read.
    $since = (Get-Date).AddSeconds(-5); $files = @($targets | Where-Object Kind -eq 'FileSystem' | ForEach-Object NativeName)
    foreach ($f in $files) { $null = [IO.File]::ReadAllBytes($f) }
    if ($autogen.Count) { $null = Native 'reg.exe' @('query', ($autogen[0].Display)) }
    $null = Native 'reg.exe' @('query', "HKU\$profileSid\Software\Microsoft\ASP.NET\4.0.30319.0")
    $null = Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/' -ErrorAction SilentlyContinue
    # Behind a proxy, c-ip is the proxy. The custom field records the client it reports.
    try { $null = Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/wela~1.htm?probe=1' -Headers @{ 'X-Forwarded-For' = '203.0.113.50'; 'Referer' = 'http://referrer.example/wela' } } catch {}
    # A harmless handler added and removed again shows up in the IIS configuration log. Put the
    # exact bytes back so that the restore below still matches the post-change fingerprint.
    $beforeHandler = [IO.File]::ReadAllBytes($apphost)
    $null = Native $appcmd @('set', 'config', '-section:system.webServer/handlers', "/+[name='WelaFixtureHandler',path='wela-fixture.txt',verb='GET',modules='StaticFileModule',resourceType='File']", '/commit:apphost')
    $null = Native $appcmd @('set', 'config', '-section:system.webServer/handlers', "/-[name='WelaFixtureHandler']", '/commit:apphost')
    Restore-FixtureConfig $beforeHandler
    $key = if ($autogen.Count) { '\REGISTRY\' + $autogen[0].NativeName }
    $profileValues = "\REGISTRY\USER\$profileSid\Software\Microsoft\ASP.NET\4.0.30319.0"
    # The Security log can lag behind the access; poll instead of sleeping once.
    $deadline = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Seconds 3
        # @() keeps one event countable: Windows PowerShell 5.1 has no .Count on a single [pscustomobject].
        $fileEvents = @(Events 4663 $since { $files -icontains $_.ObjectName -and $_.AccessList -match '%%4416' })
        $keyEvents = @(if ($key) { Events 4663 $since { $_.ProcessName -match '\\reg\.exe$' -and $_.ObjectName -ieq $key -and $_.AccessList -match '%%4432|%%4435' } })
        # The inventory itself can log PowerShell reads of this key. Require the reg.exe probe.
        $profileEvents = @(Events 4663 $since { $_.ProcessName -match '\\reg\.exe$' -and $_.ObjectName -ieq $profileValues -and $_.AccessList -match '%%4432|%%4435' })
    } while ((Get-Date) -lt $deadline -and (-not $fileEvents.Count -or ($key -and -not $keyEvents.Count) -or -not $profileEvents.Count))
    if (-not $fileEvents.Count -or ($key -and -not $keyEvents.Count) -or -not $profileEvents.Count) {
        Save 'event-diagnostics-miss.json' @{ AnyObjectAccess = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4656, 4663; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue | ForEach-Object { $_.Message.Substring(0, [Math]::Min(600, $_.Message.Length)) }); Sacl = @($targets | ForEach-Object { [pscustomobject]@{ Path = $_.Display; Aces = @(Read-WelaIisSaclAces $_) } }); Auditpol = (Native 'auditpol.exe' @('/get', "/subcategory:{$fs},{$reg}", '/r')) }
    }
    Assert ($fileEvents.Count -ge 1) 'Reading default.aspx produced Security 4663 with ReadData.'
    if ($key) { Assert ($keyEvents.Count -ge 1) 'Querying AutoGenKeys produced Security 4663 with Query/Enumerate.' }
    Assert ($profileEvents.Count -ge 1) 'Querying the keys in the pool profile produced Security 4663 with Query/Enumerate.'
    $deadline = (Get-Date).AddSeconds(90)
    do {
        $null = Native 'netsh.exe' @('http', 'flush', 'logbuffer')
        $etwEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-IIS-Logging/Logs'; StartTime = $since } -ErrorAction SilentlyContinue | ForEach-Object {
            $x = [xml]$_.ToXml(); $d = @{ Id = $_.Id }; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }; [pscustomobject]$d
        } | Where-Object { $_.'cs-uri-stem' -eq '/wela~1.htm' -and $_.CustomFields -match '203\.0\.113\.50' })
        $configEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-IIS-Configuration/Operational'; StartTime = $since } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'WelaFixtureHandler' } | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Message = $_.Message } })
        if ($etwEvents.Count -and $configEvents.Count) { break }; Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    Assert ($etwEvents.Count -ge 1 -and $etwEvents[0].Id -eq 6200) 'The ETW copy of the request, including X-Forwarded-For, reached Microsoft-IIS-Logging/Logs.'
    Assert ($configEvents.Count -ge 1) 'The handler change reached Microsoft-IIS-Configuration/Operational.'
    $siteId = ([xml](Native $appcmd @('list', 'site', 'Default Web Site', '/xml'))).SelectSingleNode('//SITE').GetAttribute('SITE.ID')
    $directory = [Environment]::ExpandEnvironmentVariables(([xml](Native $appcmd @('list', 'config', '-section:system.applicationHost/sites', '/config:*', '/xml'))).SelectSingleNode('//siteDefaults/logFile').GetAttribute('directory'))
    $logDir = Join-Path $directory "W3SVC$siteId"; $lines = @(); $deadline = (Get-Date).AddSeconds(60)
    do {
        $null = Native 'netsh.exe' @('http', 'flush', 'logbuffer')
        # -split gives plain strings; Get-Content lines carry provider properties that make ConvertTo-Json hang on 5.1.
        # Custom fields make IIS start a separate u_ex*_x.log file. Read the file that holds the probe.
        if (Test-Path -LiteralPath $logDir) {
            foreach ($log in @(Get-ChildItem -LiteralPath $logDir -Filter *.log | Sort-Object LastWriteTime -Descending)) {
                $lines = @((Get-Content -Raw -LiteralPath $log.FullName) -split "`r?`n" | Where-Object { $_ })
                if (@($lines | Where-Object { $_ -match '/wela~1\.htm probe=1 ' }).Count) { break }
            }
        }
        if (@($lines | Where-Object { $_ -match '/wela~1\.htm probe=1 ' }).Count) { break }; Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    Assert ($lines.Count) "IIS wrote a W3C log in $logDir."
    $header = @($lines | Where-Object { $_ -like '#Fields:*' })[-1]
    foreach ($field in @('date', 'time', 'c-ip', 'cs-method', 'cs-uri-stem', 'cs-uri-query', 'cs-username', 'cs(User-Agent)', 'sc-status', 'sc-substatus', 'sc-win32-status', 'time-taken')) { Assert ((($header -split ' ') | Select-Object -Skip 1) -contains $field) "W3C header has $field." }
    foreach ($field in @('sc-bytes', 'cs-bytes', 'cs-host', 's-ip', 's-port', 'cs(Referer)', 'cs-version', 's-computername', 'X-Forwarded-For')) { Assert ((($header -split ' ') | Select-Object -Skip 1) -contains $field) "W3C header has the recommended field $field." }
    Assert (@($lines | Where-Object { $_ -match '/wela~1\.htm probe=1 (\S+ )*404 ' }).Count -ge 1) 'The short-name request is logged with its query and 404.'
    Assert (@($lines | Where-Object { $_ -match '/wela~1\.htm probe=1 ' -and $_ -match ' http://referrer\.example/wela ' -and $_ -match ' 203\.0\.113\.50$' }).Count -ge 1) 'The probe line records the referrer and the X-Forwarded-For client.'
    Save 'evidence.json' @{ FileEvents = $fileEvents; KeyEvents = $(if ($autogen.Count) { $keyEvents }); ProfileEvents = $profileEvents;LogHeader = $header; LogLines = @($lines | Where-Object { $_ -match 'wela~1' }); AutoGenKeys = $autogen.Count; EtwEvents = $etwEvents; ConfigEvents = $configEvents }

    # A pool profile that is not loaded is reported, and a restore that needs it changes nothing.
    StopProfilePool
    if (-not (ProfileLoaded)) {
        $row = @((Get-WelaIisSaclPlan).Targets | Where-Object NativeName -eq $profileTarget)
        Assert ($row.Count -eq 1 -and $row[0].Status -eq 'NotLoaded') "A pool profile that is not loaded is reported: $(@($row | ForEach-Object Status) -join ',')"
        $unloadedAudit = Public 'audit-unloaded' @()
        Assert ($unloadedAudit.ExitCode -eq 1 -and $unloadedAudit.Output -match '\[NOT LOADED\]') "Audit fails while a pool profile cannot be read: $($unloadedAudit.Output)"
        $unloadedRestore = Public 'restore-unloaded' @('-Action', 'Restore', '-Backup', $id, '-Control', 'Sacl', '-Auto')
        Assert ($unloadedRestore.ExitCode -eq 1 -and $unloadedRestore.Output -match 'is not loaded' -and $unloadedRestore.Output -match 'Nothing was changed') "Restore changes nothing while the pool profile is not loaded: $($unloadedRestore.Output)"
        Assert (-not (ProfileLoaded)) 'WELA did not load the pool profile.'
    } else { Write-Host "SKIP: the profile of $profilePool stayed loaded after the pool stopped." }
    $null = Native $appcmd @('start', 'apppool', "/apppool.name:$profilePool")
    StartProfilePool

    # Verify the public rollback command rather than relying on fixture cleanup.
    $restoreArgs = @('-Action', 'Restore', '-Backup', $id, '-Auto')
    $configuredHash = (Get-FileHash -LiteralPath $apphost).Hash
    $protectedPath = Join-Path $store "$id.before"
    $good = [IO.File]::ReadAllBytes($protectedPath)
    # Older IIS backups and the new command share a format and purpose string.
    $legacySalt = [Text.Encoding]::UTF8.GetBytes("WELA.iis-auditing.v1.$id.before")
    $legacyJson = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($good, $legacySalt, 'LocalMachine'))
    Assert ((ConvertFrom-Json -InputObject $legacyJson).Id -ceq $id) 'Existing IIS backup format is preserved.'
    try {
        $bad = $good.Clone()
        $bad[$bad.Length - 1] = $bad[$bad.Length - 1] -bxor 1
        [IO.File]::WriteAllBytes($protectedPath, $bad)
        $rejected = Public 'corrupt' $restoreArgs
        Assert ($rejected.ExitCode -eq 1 -and $rejected.Output -match 'Nothing was changed' -and (Get-FileHash -LiteralPath $apphost).Hash -eq $configuredHash -and (Get-WelaIisAuditPolicyMask $fs) -eq 3) "Tampered state must be rejected: $($rejected.Output)"
    } finally { [IO.File]::WriteAllBytes($protectedPath, $good) }
    SetMask $reg 3
    $stale = Public 'stale' $restoreArgs
    Assert ($stale.ExitCode -eq 1 -and $stale.Output -match 'post-change state' -and (Get-FileHash -LiteralPath $apphost).Hash -eq $configuredHash -and (Get-WelaIisAuditPolicyMask $reg) -eq 3) "A concurrent policy change blocks restore before IIS changes: $($stale.Output)"
    SetMask $reg 1
    $partial = Public 'restore-sacl' ($restoreArgs + @('-Control', 'Sacl'))
    Assert ($partial.ExitCode -eq 0 -and $partial.Output -notmatch 'stops IIS' -and (Get-FileHash -LiteralPath $apphost).Hash -eq $configuredHash -and (Get-WelaIisAuditPolicyMask $reg) -eq 1) "SACL-only restore leaves IIS and policy intact: $($partial.Output)"
    foreach ($t in $targets) {
        Assert ((SaclText $t) -ceq $originalAuditEntries[$t.NativeName]) "Original audit entries restored on $($t.Display)."
        if ($t.Kind -eq 'FileSystem') { Assert ((Get-Acl -LiteralPath $t.NativeName).GetSecurityDescriptorSddlForm('Owner, Group, Access') -ceq $originalDacl[$t.NativeName]) "Rollback leaves the owner and DACL intact on $($t.Display)." }
    }
    $restore = Public 'restore' $restoreArgs
    Assert ($restore.ExitCode -eq 0 -and $restore.Output -match 'Verified the selected settings' -and $restore.Output -match 'stops IIS') "Restore succeeds: $($restore.Output)"
    Assert ((Get-FileHash -LiteralPath $apphost).Hash -eq $fixtureHash) 'AppCmd restored the exact pre-Configure applicationHost.config bytes.'
    Assert ((Get-WelaIisAuditPolicyMask $fs) -eq 2 -and (Get-WelaIisAuditPolicyMask $reg) -eq 0 -and (Get-WelaIisPrecedence).State -eq $beforePrecedence.State) 'Original masks and policy precedence restored.'
    foreach ($name in $logNames) { Assert ((LogText $name) -ceq 'Enabled=False;MaxSize=1052672') "Restore returned $name to disabled, 1 MB." }
    # AppCmd restarted IIS, which unloaded the pool profile. Checking its entry needs it loaded.
    StartProfilePool
    $restoredAgain = Public 'restore-repeat' $restoreArgs
    Assert ($restoredAgain.ExitCode -eq 0 -and $restoredAgain.Output -match 'Nothing to restore' -and $restoredAgain.Output -notmatch 'stops IIS') "Repeat restore skips AppCmd: $($restoredAgain.Output)"
    Save 'rollback.json' @{ Precedence = $beforePrecedence.State; ApplicationHostRestored = ((Get-FileHash -LiteralPath $apphost).Hash -eq $fixtureHash); Service = [string](Get-Service W3SVC).Status; Targets = $targets.Count; Masks = @((Get-WelaIisAuditPolicyMask $fs), (Get-WelaIisAuditPolicyMask $reg)) }

    # Exercise the central log schema on IIS itself. Only SiteName is missing.
    $centralFlags = $WelaIisW3cFields -join ','
    $null = Native $appcmd @('set', 'config', '-section:system.applicationHost/log', '/centralLogFileMode:CentralW3C', '/centralW3CLogFile.enabled:true', "/centralW3CLogFile.logExtFileFlags:$centralFlags", '/commit:apphost')
    $centralPlan = Get-WelaIisW3cPlan
    $centralScope = @($centralPlan.Scopes | Where-Object Id -eq 'Central W3C log')
    Assert ($centralScope.Count -eq 1 -and ($centralScope[0].Missing -join ',') -ceq 'SiteName') 'Central W3C needs a site identity even with all per-site fields.'
    $centralRun = Public 'central-configure' @('-Action', 'Configure', '-Control', 'W3cLogging', '-Auto')
    Assert ($centralRun.ExitCode -eq 0) "Central configuration succeeds: $($centralRun.Output)"
    $centralBackups = @(WelaBackups | Where-Object { $originalBackups -notcontains $_ -and $_ -ne $id })
    Assert ($centralBackups.Count -eq 1) 'The central W3C-only change has its own AppCmd backup.'
    $currentHash = (Get-FileHash -LiteralPath $apphost).Hash
    $wrongGroup = Public 'restore-unrelated' @('-Action', 'Restore', '-Control', 'DfirLogging', '-Backup', $centralBackups[0], '-Auto')
    Assert ($wrongGroup.ExitCode -eq 1 -and $wrongGroup.Output -match 'no attempted changes' -and (Get-FileHash -LiteralPath $apphost).Hash -ceq $currentHash) "DfirLogging must leave a W3C-only backup alone: $($wrongGroup.Output)"
    $central = Read-WelaIisCentralLog
    Assert ($central.Mode -eq 'CentralW3C' -and (ConvertTo-WelaIisFlagList $central.LogFile.logExtFileFlags) -contains 'SiteName') 'IIS records the site in central W3C mode.'
    # Central W3C logs take the recommended fields, but IIS has no custom fields or ETW target for them.
    $centralDfir = Public 'central-dfir' @('-Action', 'Configure', '-Control', 'DfirLogging', '-Auto')
    $central = Read-WelaIisCentralLog
    Assert ($centralDfir.ExitCode -eq 0 -and $centralDfir.Output -match '\[UNSUPPORTED\] X-Forwarded-For and the ETW copy' -and $centralDfir.Output -notmatch '\[ERROR\]') "Central DfirLogging succeeds and reports what central logs cannot store: $($centralDfir.Output)"
    foreach ($field in $WelaIisDfirW3cFields) { Assert ((ConvertTo-WelaIisFlagList $central.LogFile.logExtFileFlags) -contains $field) "The central W3C log records $field." }
    Save 'central.json' $central

    # Two matching lists are not necessarily inherited. Give the site an explicit
    # logFile before appending a field, then add the same field to the defaults.
    $null = Native $appcmd @('set', 'config', '-section:system.applicationHost/log', '/centralLogFileMode:Site', '/commit:apphost')
    $null = Native $appcmd @('set', 'site', 'Default Web Site', '/logFile.period:Hourly')
    $field = "customFields.[logFieldName='X-Wela-Test',sourceName='X-Wela-Test',sourceType='RequestHeader']"
    $null = Native $appcmd @('set', 'site', 'Default Web Site', "/+logFile.$field")
    $null = Native $appcmd @('set', 'config', '-section:system.applicationHost/sites', "/+siteDefaults.logFile.$field", '/commit:apphost')
    $matching = Public 'matching-field-lists' @('-Control', 'DfirLogging', '-Auto')
    Assert ($matching.ExitCode -eq 0 -and $matching.Output -match 'Recheck \d+ site') "Matching lists are fixed in one pass: $($matching.Output)"
    $xml = [xml]([IO.File]::ReadAllText($apphost))
    foreach ($path in @('//siteDefaults', "//site[@name='Default Web Site']")) {
        $names = @($xml.SelectNodes("$path/logFile/customFields/add") | ForEach-Object { $_.GetAttribute('logFieldName') })
        Assert (($names -join ',') -ceq 'X-Wela-Test,X-Forwarded-For') "$path keeps its custom field and gains X-Forwarded-For exactly once."
    }
} catch { $failure = $_ } finally {
    try { Restore-FixtureConfig $originalHost } catch { $cleanupErrors += "applicationHost.config: $_" }
    foreach ($name in @(WelaBackups | Where-Object { $originalBackups -notcontains $_ })) {
        try {
            $null = Native $appcmd @('delete', 'backup', $name)
            foreach ($suffix in @('before','after')) {
                $file = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) "WELA-IisAuditing\$name.$suffix"
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
            }
        } catch { $cleanupErrors += "IIS backup ${name}: $_" }
    }
    foreach ($name in @(StoreFiles | Where-Object { $originalStore -notcontains $_ })) {
        try { Remove-Item -LiteralPath (Join-Path $store $name) -Force } catch { $cleanupErrors += "WELA backup file ${name}: $_" }
    }
    foreach ($name in @($originalLogs.Keys)) { try { SetLog $name $originalLogs[$name] } catch { $cleanupErrors += "event log ${name}: $_" } }
    foreach ($g in @($fs, $reg)) { try { SetMask $g $originalMasks[$g] } catch { $cleanupErrors += "audit mask ${g}: $_" } }
    try {
        if ($originalPrecedence.State -eq 'NotConfigured') { Remove-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value $originalPrecedence.Value -Type DWord }
    } catch { $cleanupErrors += "precedence: $_" }
    foreach ($t in $targets) {
        # The restore assertions already checked the pool profile entry while it was loaded.
        if ($t.NativeName -like 'USERS\*' -and -not (Test-WelaIisProfileLoaded $t.NativeName)) { continue }
        try {
            $original =[Security.AccessControl.RawSecurityDescriptor]::new([Convert]::FromBase64String($originalSacl[$t.NativeName]), 0)
            $bytes = $null
            if ($original.SystemAcl) { $bytes = New-Object byte[] $original.SystemAcl.BinaryLength; $original.SystemAcl.GetBinaryForm($bytes, 0) }
            [WELA.IisNative]::WriteSacl($t.NativeName, $t.NativeType, $bytes)
            $before = if ($original.SystemAcl) { (@($original.SystemAcl | ForEach-Object { $b = New-Object byte[] $_.BinaryLength; $_.GetBinaryForm($b, 0); [Convert]::ToBase64String($b) }) -join ',') } else { '' }
            if ((SaclText $t) -cne $before) { $cleanupErrors += "SACL not restored on $($t.Display)" }
        } catch { $cleanupErrors += "SACL $($t.Display): $_" }
    }
    $finalLogs = @{}; foreach ($name in @($originalLogs.Keys)) { try { $finalLogs[$name] = LogText $name } catch { $finalLogs[$name] = "$_" } }
    if (@($originalLogs.Keys | Where-Object { $finalLogs[$_] -cne $originalLogs[$_] }).Count) { $cleanupErrors += 'Event log settings differ from the original.' }
    $final = @{ EventLogs = $finalLogs; Masks = @{ $fs = Get-WelaIisAuditPolicyMask -Guid $fs; $reg = Get-WelaIisAuditPolicyMask -Guid $reg }; Precedence = Get-WelaIisPrecedence; ApplicationHostRestored = ([Convert]::ToBase64String([IO.File]::ReadAllBytes($apphost)) -ceq [Convert]::ToBase64String($originalHost)); Backups = @(WelaBackups); Errors = $cleanupErrors }
    if ($final.Masks[$fs] -ne $originalMasks[$fs] -or $final.Masks[$reg] -ne $originalMasks[$reg] -or -not $final.ApplicationHostRestored -or $final.Precedence.State -ne $originalPrecedence.State -or $final.Backups.Count -ne $originalBackups.Count) { $cleanupErrors += 'Final state differs from the original.' }
    Save 'cleanup.json' $final
}
if ($failure) { throw $failure }
if ($cleanupErrors.Count) { throw "Cleanup failed: $($cleanupErrors -join '; ')" }
Write-Host "PASS: $count native IIS auditing assertions (targets: $($targets.Count), AutoGenKeys: $($autogen.Count))."
exit 0
