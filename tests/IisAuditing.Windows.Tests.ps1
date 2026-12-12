param([switch]$AllowDisposableAuditWrite)
$ErrorActionPreference='Stop'
if(-not $AllowDisposableAuditWrite -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Explicit opt-in on a disposable GitHub-hosted Windows runner is required.'}
$repo=Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'scripts/Configuration.ps1')
. (Join-Path $repo 'scripts/IisAuditing.ps1')
. (Join-Path $repo 'scripts/SelectedSaclConfiguration.ps1')
Import-Module (Join-Path $repo 'modules/AuditProfiles.psm1') -Force
$engine=(Get-Process -Id $PID).Path;$count=0;$failure=$null;$cleanupErrors=@()
$root=Join-Path $env:RUNNER_TEMP ('wela-iis-auditing-'+[guid]::NewGuid().ToString('N'));$null=New-Item -ItemType Directory $root
$fs='0cce921d-69ae-11d9-bed3-505054503030';$reg='0cce921e-69ae-11d9-bed3-505054503030'
$appcmd=Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe';$apphost=Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
function Assert($Value,$Message){if(-not $Value){throw $Message};$script:count++}
function Save($Name,$Value){ConvertTo-Json -InputObject $Value -Depth 10|Set-Content -LiteralPath (Join-Path $root $Name) -Encoding UTF8}
function Native([string]$File,[string[]]$Arguments,[int[]]$Codes=@(0)){
    $prior=$ErrorActionPreference;$ErrorActionPreference='Continue';$global:LASTEXITCODE=$null
    $out=@(& $File @Arguments 2>&1);$code=$global:LASTEXITCODE;$ErrorActionPreference=$prior
    if($code -notin $Codes){throw "$File $($Arguments -join ' ') exited $code : $($out -join ' ')"};$out -join "`n"
}
Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;using System.Security.AccessControl;
public static class WelaIisFixtureSacl {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)] static extern uint SetNamedSecurityInfo(string name,uint type,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
 // Restore exactly the original SACL bytes of a fixture-recorded descriptor (SACL only).
 public static void Restore(string name,uint type,string descriptor){
  RawSecurityDescriptor sd=new RawSecurityDescriptor(Convert.FromBase64String(descriptor),0);IntPtr buffer=IntPtr.Zero;
  try{
   if(sd.SystemAcl!=null){byte[] b=new byte[sd.SystemAcl.BinaryLength];sd.SystemAcl.GetBinaryForm(b,0);buffer=Marshal.AllocHGlobal(b.Length);Marshal.Copy(b,0,buffer,b.Length);}
   uint error=SetNamedSecurityInfo(name,type,8,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,buffer);if(error!=0)throw new System.ComponentModel.Win32Exception((int)error);
  }finally{if(buffer!=IntPtr.Zero)Marshal.FreeHGlobal(buffer);}
 }
}
public static class WelaIisFixturePipe {
 public static System.Threading.Tasks.Task<string> Read(System.IO.TextReader reader){return reader.ReadToEndAsync();}
}
'@
function Public([string]$Label,[string[]]$Arguments){
    $all=@('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $repo 'WELA.ps1'),'iis-auditing')+$Arguments+@('-ResultsPath',(Join-Path $root "$Label.json"))
    foreach($a in $all){if($a.Contains('"') -or $a.EndsWith('\') -or $a -match '[\x00-\x1f]'){throw 'Ambiguous fixture argument.'}}
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$engine;$info.Arguments=(@($all|ForEach-Object {'"'+$_+'"'}) -join ' ');$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($info)
    try{
        $stdout=[WelaIisFixturePipe]::Read($process.StandardOutput);$stderr=[WelaIisFixturePipe]::Read($process.StandardError)
        if(-not $process.WaitForExit(600000)){throw 'Public command exceeded ten minutes.'}
        $null=[Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr),10000)
        ($stdout.Result+"`n"+$stderr.Result)|Set-Content -LiteralPath (Join-Path $root "$Label.txt") -Encoding UTF8
        [pscustomobject]@{ExitCode=$process.ExitCode;Report=(Get-Content -Raw -LiteralPath (Join-Path $root "$Label.json")|ConvertFrom-Json)}
    }finally{if(-not $process.HasExited){$process.Kill()};$process.Dispose()}
}
function Events([int]$Id,[datetime]$Since,[scriptblock]$Match){
    @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=$Id;StartTime=$Since} -ErrorAction SilentlyContinue|ForEach-Object{
        $x=[xml]$_.ToXml();$d=@{};foreach($n in $x.Event.EventData.Data){$d[$n.Name]=[string]$n.'#text'};[pscustomobject]$d
    }|Where-Object $Match)
}

# The fixture installs IIS with ASP.NET 4.x and owns only the settings it records below.
$installed=Test-Path -LiteralPath $appcmd
$preModule=@()
if($installed){
    # Hosted images ship IIS. Record whether its HTTP Logging role service is present before ensuring it.
    $pre=Public 'preinstall-audit' @()
    Assert ($pre.ExitCode -eq 0) 'Audit runs on the image as shipped.'
    $preModule=@($pre.Report.Plan.W3c.Scopes|Where-Object Id -eq 'IisLogging/Module')
    if($preModule.Count){Assert ($preModule[0].Status -ceq 'Blocked' -and @($pre.Report.Rules|Where-Object{$_.Id -like 'kumade-*' -and $_.State -ceq 'PrerequisitesMissing'}).Count -eq 2) 'A missing HTTP Logging role service blocks the W3C rules.'}
}
$null=Native 'dism.exe' @('/online','/enable-feature','/all','/norestart','/featurename:IIS-WebServerRole','/featurename:IIS-WebServer','/featurename:IIS-HttpLogging','/featurename:IIS-DefaultDocument','/featurename:IIS-StaticContent','/featurename:IIS-HttpErrors','/featurename:IIS-ASPNET45') @(0,3010)
Start-Service W3SVC
# Start a worker first: ASP.NET creates AutoGenKeys for an application pool identity when the pool starts.
try{$null=Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/' -TimeoutSec 60}catch{Write-Host "Warm-up request: $_"}
function SiteDefaultFlags{ConvertTo-WelaIisFlagList ([xml](Native $appcmd @('list','config','-section:system.applicationHost/sites','/config:*','/xml'))).SelectSingleNode('//siteDefaults/logFile').GetAttribute('logExtFileFlags')}
$originalHost=[IO.File]::ReadAllBytes($apphost)
$originalMasks=@{$fs=Get-WelaAuditPolicyMask -Guid $fs;$reg=Get-WelaAuditPolicyMask -Guid $reg}
$originalPrecedence=Get-WelaRegistryState 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SCENoApplyLegacyAuditPolicy
Assert (-not $originalPrecedence.ValueExists -or ($originalPrecedence.Type -ceq 'DWord' -and $originalPrecedence.Value -in 0,1)) 'Unknown original precedence is preserved.'
$targets=@(Get-WelaIisSaclTargets)
$originalSacl=@{};foreach($t in $targets){$originalSacl[$t.Path]=(Read-WelaIisSacl $t).DescriptorBase64}
Save 'original.json' @{PreinstalledIis=$installed;PreinstallModuleScope=$preModule;Masks=$originalMasks;Precedence=$originalPrecedence;Targets=$targets;Descriptors=$originalSacl;Engine=$PSVersionTable.PSVersion.ToString();Build=[Environment]::OSVersion.Version.ToString();Commit=$env:GITHUB_SHA}
Assert (@($targets|Where-Object Kind -eq 'FileSystem').Count -ge 1) 'The component store holds at least one aspnet_webadmin default.aspx.'
$autogen=@($targets|Where-Object Kind -eq 'Registry')
try{
    # Owned non-compliance: no object auditing, a trimmed W3C field list and error-only logging.
    Set-WelaEffectiveAuditPolicy -Guid $fs -Mask 0 -Mode exact;Set-WelaEffectiveAuditPolicy -Guid $reg -Mask 0 -Mode exact
    $null=Native $appcmd @('set','config','-section:system.applicationHost/sites','/siteDefaults.logFile.logExtFileFlags:Date,Time,ClientIP,UriStem,HttpStatus','/commit:apphost')
    $null=Native $appcmd @('set','config','-section:system.webServer/httpLogging','/selectiveLogging:LogError','/commit:apphost')

    $audit=Public 'audit' @()
    Assert ($audit.ExitCode -eq 0 -and $audit.Report.Status -ceq 'ChangeRequired') "Audit reports required changes: $($audit.Report.Plan.Diagnostic)"
    Assert ((Get-WelaAuditPolicyMask -Guid $fs) -eq 0 -and ((SiteDefaultFlags) -join ',') -ceq 'Date,Time,ClientIP,UriStem,HttpStatus') "Audit changes nothing: mask $(Get-WelaAuditPolicyMask -Guid $fs), flags $((SiteDefaultFlags) -join ',')."
    $plan=Public 'plan' @('-IisAuditAction','Plan');Assert ($plan.ExitCode -eq 0 -and @($plan.Report.Plan.Sacl.Targets).Count -eq $targets.Count) 'Plan reads every discovered target.'
    $dry=Public 'dryrun' @('-IisAuditAction','Configure','-DryRun')
    Assert ($dry.ExitCode -eq 0 -and $dry.Report.DryRun -and (Get-WelaAuditPolicyMask -Guid $reg) -eq 0) 'Dry run changes nothing.'
    $backup=Join-Path $root 'backup-1'
    $configure=Public 'configure' @('-IisAuditAction','Configure','-Auto','-BackupPath',$backup)
    Assert ($configure.ExitCode -eq 0 -and $configure.Report.Failed -eq 0) "Configure succeeds: $(@($configure.Report.Results|Where-Object Status -eq 'Failed'|ForEach-Object{$_.Id+' '+$_.Diagnostic}) -join '; ')"
    Assert (((Get-WelaAuditPolicyMask -Guid $fs) -band 1) -and ((Get-WelaAuditPolicyMask -Guid $reg) -band 1)) 'File System and Registry success auditing are enabled.'
    Assert ((Get-WelaRegistryState 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SCENoApplyLegacyAuditPolicy).Value -eq 1) 'Typed audit precedence is enabled.'
    foreach($t in $targets){Assert (Test-WelaIisSaclCompliant (Read-WelaIisSacl $t) $t) "Audit ACE present on $($t.Path)."}
    $flags=@(SiteDefaultFlags)
    foreach($field in $script:WelaIisW3cFields){Assert ($flags -contains $field) "siteDefaults logs $field."}
    Assert (([xml](Native $appcmd @('list','config','-section:system.webServer/httpLogging','/config:*','/xml'))).SelectSingleNode('//*[@selectiveLogging]').GetAttribute('selectiveLogging') -ceq 'LogAll') 'Every request is logged.'
    Assert ((Test-Path (Join-Path $backup 'applicationHost.config')) -and (Test-Path (Join-Path $backup 'before.jsonl'))) 'applicationHost.config and the original values are backed up.'
    Assert (@($configure.Report.Rules|Where-Object{$_.State -notin @('PrerequisitesObserved','NotApplicable')}).Count -eq 0) "Every applicable rule has its prerequisites: $(@($configure.Report.Rules|ForEach-Object{$_.Id+'='+$_.State}) -join ', ')"
    $again=Public 'repeat' @('-IisAuditAction','Configure','-Auto','-BackupPath',(Join-Path $root 'backup-2'))
    Assert ($again.ExitCode -eq 0 -and @($again.Report.Results|Where-Object Status -ne 'AlreadyCompliant').Count -eq 0) 'A second run is idempotent.'

    # Benign local evidence that the SACLs and fields produce what the rules read.
    $since=(Get-Date).AddSeconds(-5);$files=@($targets|Where-Object Kind -eq 'FileSystem'|ForEach-Object Path)
    foreach($f in $files){$null=[IO.File]::ReadAllBytes($f)}
    if($autogen.Count){$null=Native 'reg.exe' @('query',($autogen[0].Path -replace '^HKEY_LOCAL_MACHINE','HKLM'))}
    $null=Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/' -ErrorAction SilentlyContinue
    try{$null=Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/wela~1.htm?probe=1'}catch{}
    $key=if($autogen.Count){'\REGISTRY\MACHINE\'+($autogen[0].Path -replace '^HKEY_LOCAL_MACHINE\\','')}
    # The Security log can lag behind the access; poll instead of sleeping once.
    $deadline=(Get-Date).AddSeconds(60)
    do{
        Start-Sleep -Seconds 3
        # @() keeps one event countable: Windows PowerShell 5.1 has no .Count on a single [pscustomobject].
        $fileEvents=@(Events 4663 $since {$files -icontains $_.ObjectName -and $_.AccessList -match '%%4416'})
        $keyEvents=@(if($key){Events 4663 $since {$_.ObjectName -ieq $key -and $_.AccessList -match '%%4432|%%4435'}})
    }while((Get-Date) -lt $deadline -and (-not $fileEvents.Count -or ($key -and -not $keyEvents.Count)))
    Start-Sleep -Seconds 5;$fileEvents=@(Events 4663 $since {$files -icontains $_.ObjectName -and $_.AccessList -match '%%4416'})
    # Per-file outcome and hard links: the rule matches the WinSxS name, so record which names Windows logged.
    $perFile=@(foreach($f in $files){$links=@();try{$links=@((Native 'fsutil.exe' @('hardlink','list',$f)) -split "`r?`n"|Where-Object{$_})}catch{$links=@("fsutil: $_")};[pscustomobject]@{Path=$f;Events=@($fileEvents|Where-Object{$_.ObjectName -ieq $f}).Count;Links=$links}})
    $near=@(foreach($id in 4656,4663){Events $id $since {$_.ObjectName -match 'webadmin|AutoGenKeys'}})
    Save 'event-diagnostics.json' @{PerFile=$perFile;Near=$near;Engine=$PSVersionTable.PSVersion.ToString()}
    if(-not $fileEvents.Count -or ($key -and -not $keyEvents.Count)){
        Save 'event-diagnostics-miss.json' @{AnyObjectAccess=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4656,4663;StartTime=$since} -MaxEvents 20 -ErrorAction SilentlyContinue|ForEach-Object{$_.Message.Substring(0,[Math]::Min(600,$_.Message.Length))});Sacl=@($targets|ForEach-Object{[pscustomobject]@{Path=$_.Path;Aces=(Read-WelaIisSacl $_).Aces}});Auditpol=(Native 'auditpol.exe' @('/get','/subcategory:{0cce921d-69ae-11d9-bed3-505054503030},{0cce921e-69ae-11d9-bed3-505054503030}','/r'))}
    }
    Assert ($fileEvents.Count -ge 1) 'Reading default.aspx produced Security 4663 with ReadData.'
    if($key){Assert ($keyEvents.Count -ge 1) 'Querying AutoGenKeys produced Security 4663 with Query/Enumerate.'}
    $siteId=([xml](Native $appcmd @('list','site','Default Web Site','/xml'))).SelectSingleNode('//SITE').GetAttribute('SITE.ID')
    $directory=[Environment]::ExpandEnvironmentVariables(([xml](Native $appcmd @('list','config','-section:system.applicationHost/sites','/config:*','/xml'))).SelectSingleNode('//siteDefaults/logFile').GetAttribute('directory'))
    $logDir=Join-Path $directory "W3SVC$siteId";$lines=@();$deadline=(Get-Date).AddSeconds(60)
    do{
        $null=Native 'netsh.exe' @('http','flush','logbuffer')
        if(Test-Path -LiteralPath $logDir){$log=Get-ChildItem -LiteralPath $logDir -Filter *.log|Sort-Object LastWriteTime|Select-Object -Last 1;if($log){$lines=@((Get-Content -Raw -LiteralPath $log.FullName) -split "`r?`n"|Where-Object{$_})}}
        if(@($lines|Where-Object{$_ -match '/wela~1\.htm probe=1 '}).Count){break};Start-Sleep -Seconds 3
    }while((Get-Date) -lt $deadline)
    Save 'iis-diagnostics.json' @{SiteId=$siteId;Directory=$directory;Listing=@(if(Test-Path -LiteralPath $directory){((Get-ChildItem -LiteralPath $directory -Recurse -Name) -join "`n") -split "`n"});Modules=@(([xml](Native $appcmd @('list','module','/xml'))).SelectNodes('//MODULE')|ForEach-Object{$_.GetAttribute('MODULE.NAME')});Tail=@($lines|Select-Object -Last 20)}
    Assert ($lines.Count) "IIS wrote a W3C log in $logDir."
    $header=@($lines|Where-Object{$_ -like '#Fields:*'})[-1]
    foreach($field in @('date','time','c-ip','cs-uri-stem','cs-uri-query','sc-status','sc-substatus','sc-win32-status')){Assert ((($header -split ' ')|Select-Object -Skip 1) -contains $field) "W3C header has $field."}
    Assert (@($lines|Where-Object{$_ -match '/wela~1\.htm probe=1 (\S+ )*404 '}).Count -ge 1) 'The short-name request is logged with its query and 404.'
    Save 'evidence.json' @{FileEvents=$fileEvents;KeyEvents=$(if($autogen.Count){$keyEvents});LogHeader=$header;AutoGenKeys=$autogen.Count}
}catch{$failure=$_}finally{
    try{[IO.File]::WriteAllBytes($apphost,$originalHost)}catch{$cleanupErrors+="applicationHost.config: $_"}
    foreach($g in @($fs,$reg)){try{Set-WelaEffectiveAuditPolicy -Guid $g -Mask $originalMasks[$g] -Mode exact}catch{$cleanupErrors+="audit mask ${g}: $_"}}
    try{if($originalPrecedence.ValueExists){Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value $originalPrecedence.Value -Type DWord}else{Remove-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue}}catch{$cleanupErrors+="precedence: $_"}
    Initialize-WelaSelectedSaclNative
    foreach($t in $targets){
        try{
            $privilege=New-Object Wela.SelectedSacl.Privilege
            try{[WelaIisFixtureSacl]::Restore($(if($t.Kind -eq 'Registry'){$t.Path -replace '^HKEY_LOCAL_MACHINE','MACHINE'}else{$t.Path}),$(if($t.Kind -eq 'Registry'){4}else{1}),$originalSacl[$t.Path])}finally{$privilege.Dispose()}
            $restored=([Security.AccessControl.RawSecurityDescriptor]::new([Convert]::FromBase64String((Read-WelaIisSacl $t).DescriptorBase64),0)).SystemAcl
            $before=([Security.AccessControl.RawSecurityDescriptor]::new([Convert]::FromBase64String($originalSacl[$t.Path]),0)).SystemAcl
            $text={param($acl) if($acl){@($acl|ForEach-Object{$b=New-Object byte[] $_.BinaryLength;$_.GetBinaryForm($b,0);[Convert]::ToBase64String($b)}) -join ','}}
            if((& $text $restored) -cne (& $text $before)){$cleanupErrors+="SACL not restored on $($t.Path)"}
        }catch{$cleanupErrors+="SACL $($t.Path): $_"}
    }
    $final=@{Masks=@{$fs=Get-WelaAuditPolicyMask -Guid $fs;$reg=Get-WelaAuditPolicyMask -Guid $reg};Precedence=Get-WelaRegistryState 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SCENoApplyLegacyAuditPolicy;ApplicationHostRestored=([Convert]::ToBase64String([IO.File]::ReadAllBytes($apphost)) -ceq [Convert]::ToBase64String($originalHost));Errors=$cleanupErrors}
    if($final.Masks[$fs] -ne $originalMasks[$fs] -or $final.Masks[$reg] -ne $originalMasks[$reg] -or -not $final.ApplicationHostRestored){$cleanupErrors+='Final state differs from the original.'}
    Save 'cleanup.json' $final
}
if($failure){throw $failure}
if($cleanupErrors.Count){throw "Cleanup failed: $($cleanupErrors -join '; ')"}
Write-Host "PASS: $count native IIS exploit telemetry assertions (targets: $($targets.Count), AutoGenKeys: $($autogen.Count))."
exit 0
