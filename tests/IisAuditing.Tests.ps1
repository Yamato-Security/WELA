$ErrorActionPreference='Stop';$repo=Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'scripts/Configuration.ps1')
. (Join-Path $repo 'scripts/IisAuditing.ps1')
$root=Join-Path ([IO.Path]::GetTempPath()) ('wela-iis-test-'+[guid]::NewGuid().ToString('N'));$null=New-Item -ItemType Directory $root
$count=0;$sequence=0
# Portable runs have no Windows directory; every file operation under it is mocked below.
if(-not $env:SystemRoot){$env:SystemRoot=$root}
function Assert($Value,$Message){if(-not $Value){throw $Message};$script:count++}
$fs='0cce921d-69ae-11d9-bed3-505054503030';$reg='0cce921e-69ae-11d9-bed3-505054503030'
$autogen='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
$webadmin='C:\Windows\WinSxS\amd64_netfx4-aspnet_webadmin_default_aspx_b03f5f7f11d50a3a_4.0.15805.0_none_0\default.aspx'
function Reset {
    $script:masks=@{$fs=2;$reg=0};$script:precedence=[pscustomobject]@{KeyExists=$true;ValueExists=$false;Value=$null;Type=$null}
    $script:acl=@{$autogen=@([pscustomobject]@{Sid='S-1-1-0';Mask=9;Flags=0x80+2;Ordinary=$true;Binary='f'});$webadmin=@()}
    $script:identity=@{$autogen='reg:1';$webadmin='file:1'};$script:installed=$true
    $script:iis=@{Mode='Site';Central=[ordered]@{enabled='false';logExtFileFlags='Date,Time'}
        Defaults=[ordered]@{logFormat='W3C';enabled='true';logTargetW3C='ETW';logExtFileFlags='Date,Time,Cookie,ClientIP,UriStem,HttpStatus'}
        Sites=@([ordered]@{Name='Default Web Site';Explicit=[ordered]@{}},[ordered]@{Name='Legacy';Explicit=[ordered]@{logExtFileFlags='Date,Time'}})
        Module=@{Global=$true;Server=$true};Server=[ordered]@{dontLog='false';selectiveLogging='LogError'};Apps=[ordered]@{'Default Web Site/'=[ordered]@{};'Legacy/'=[ordered]@{selectiveLogging='LogSuccessful'}}}
    $script:writes=New-Object System.Collections.Generic.List[string];$script:copies=0;$script:failRead=$false;$script:promptChange=$null
}
function Get-WelaIisHost {[pscustomobject]@{Build=26100;ProductType=3;Is64BitOperatingSystem=$true}}
function Get-WelaIisAppcmdPath {if($script:installed){'C:\Windows\System32\inetsrv\appcmd.exe'}}
function Get-WelaIisAutoGenKeyPaths {$autogen}
function Get-WelaIisWebAdminFiles {$webadmin}
function Read-WelaIisSacl {param($Target)
    if($script:failRead){throw 'A required privilege is not held by the client.'}
    [pscustomobject]@{Identity=$script:identity[$Target.Path];DescriptorBase64=(@($script:acl[$Target.Path]|ForEach-Object{"$($_.Sid)/$($_.Mask)/$($_.Flags)"}) -join ';');Aces=@($script:acl[$Target.Path])}
}
function Add-WelaIisSacl {param($Target,$Snapshot)
    Assert ($Target.Path -in @($autogen,$webadmin)) 'Only discovered targets are written.'
    $script:writes.Add("sacl:$($Target.Path):$($Target.Mask):$($Target.Flags)")
    $script:acl[$Target.Path]=@($script:acl[$Target.Path])+[pscustomobject]@{Sid='S-1-1-0';Mask=$Target.Mask;Flags=$Target.Flags;Ordinary=$true;Binary='n'}
    Read-WelaIisSacl $Target
}
function Get-WelaRegistryState {param($Path,$Name) Assert ($Name -ceq 'SCENoApplyLegacyAuditPolicy') 'Only audit precedence is read from the registry.';$script:precedence|ConvertTo-Json|ConvertFrom-Json}
function Set-ItemProperty {param($LiteralPath,$Name,$Value,$Type,$ErrorAction)
    Assert ($Name -ceq 'SCENoApplyLegacyAuditPolicy' -and $Value -eq 1 -and $Type -ceq 'DWord') 'Only typed audit precedence is written.'
    $script:writes.Add('precedence');$script:precedence=[pscustomobject]@{KeyExists=$true;ValueExists=$true;Value=1;Type='DWord'}
}
function New-WelaRegistryKey {param($Path)}
function Get-WelaAuditPolicyMask {param($Guid) $script:masks[$Guid]}
function Invoke-WelaNative {param($FilePath,$Arguments)
    Assert ($FilePath -eq 'auditpol.exe' -and $Arguments[0] -eq '/set' -and $Arguments -notcontains '/success:disable' -and $Arguments -notcontains '/failure:disable') 'Audit policy uses minimum mode only.'
    $guid=$Arguments[1].Substring(14).Trim('{','}');$script:writes.Add("auditpol:$guid")
    if($Arguments -contains '/success:enable'){$script:masks[$guid]=$script:masks[$guid] -bor 1}
}
function Copy-Item {param($LiteralPath,$Destination,$ErrorAction) $script:copies++;Set-Content -LiteralPath $Destination -Value 'copy'}
function Read-Host {param($Prompt) if($script:promptChange -and $Prompt.Contains($script:promptOn)){& $script:promptChange};'Y'}
function Attr($Map){(@($Map.Keys|ForEach-Object{"$_=""$($Map[$_])"""}) -join ' ')}
function Effective($App){$e=[ordered]@{};foreach($k in $script:iis.Server.Keys){$e[$k]=$script:iis.Server[$k]};foreach($k in $script:iis.Apps[$App].Keys){$e[$k]=$script:iis.Apps[$App][$k]};$e}
function Invoke-WelaIisAppcmd {param([string[]]$Arguments)
    $a=$Arguments -join ' '
    if($Arguments[0] -eq 'list'){
        if($a -like '*system.applicationHost/log*'){return "noise`n<appcmd><CONFIG><system.applicationHost-log centralLogFileMode=""$($script:iis.Mode)""><centralW3CLogFile $(Attr $script:iis.Central) /></system.applicationHost-log></CONFIG></appcmd>"}
        if($a -like '*applicationHost/sites*/config:*'){return "<appcmd><CONFIG><system.applicationHost-sites><site name=""x"" id=""9""><logFile logFormat=""IIS"" /></site><siteDefaults><logFile $(Attr $script:iis.Defaults) /></siteDefaults></system.applicationHost-sites></CONFIG></appcmd>"}
        if($a -like '*applicationHost/sites*'){return '<appcmd><CONFIG><system.applicationHost-sites>'+(@($script:iis.Sites|ForEach-Object{"<site name=""$($_.Name)"">"+$(if($_.Explicit.Count){"<logFile $(Attr $_.Explicit) />"})+'</site>'}) -join '')+'<siteDefaults><logFile logFormat="W3C" /></siteDefaults></system.applicationHost-sites></CONFIG></appcmd>'}
        if($a -like '*system.webServer/globalModules*'){return '<appcmd><CONFIG><system.webServer-globalModules><add name="UriCacheModule" image="x" />'+$(if($script:iis.Module.Global){'<add name="HttpLoggingModule" image="%windir%\System32\inetsrv\loghttp.dll" />'})+'</system.webServer-globalModules></CONFIG></appcmd>'}
        if($a -like '*system.webServer/modules*'){return '<appcmd><CONFIG><system.webServer-modules><add name="StaticFileModule" lockItem="true" />'+$(if($script:iis.Module.Server){'<add name="HttpLoggingModule" lockItem="true" />'})+'</system.webServer-modules></CONFIG></appcmd>'}
        if($Arguments[1] -eq 'app'){return '<appcmd>'+(@($script:iis.Apps.Keys|ForEach-Object{"<APP APP.NAME=""$_"" />"}) -join '')+'</appcmd>'}
        if($a -like '*httpLogging*'){$m=if($Arguments[2] -like '-section:*'){$script:iis.Server}else{Effective $Arguments[2]};return "<appcmd><CONFIG><system.webServer-httpLogging $(Attr $m) /></CONFIG></appcmd>"}
        throw "Unexpected list: $a"
    }
    Assert ($Arguments[0] -eq 'set') "Only list/set appcmd verbs are used: $a";$script:writes.Add("appcmd:$a")
    $values=@($Arguments|Where-Object{$_ -like '/*:*' -and $_ -ne '/commit:apphost'}|ForEach-Object{$i=$_.IndexOf(':');[pscustomobject]@{Name=$_.Substring(1,$i-1);Value=$_.Substring($i+1)}})
    if($a -like '*system.applicationHost/sites*'){foreach($v in $values){Assert ($v.Name -like 'siteDefaults.logFile.*') 'siteDefaults only.';$script:iis.Defaults[$v.Name.Substring(21)]=$v.Value}}
    elseif($Arguments[1] -eq 'site'){$site=@($script:iis.Sites|Where-Object{$_.Name -ceq $Arguments[2]});Assert ($site.Count -eq 1) 'Known site.';foreach($v in $values){$site[0].Explicit[$v.Name.Substring(8)]=$v.Value}}
    elseif($a -like '*system.applicationHost/log*'){foreach($v in $values){$script:iis.Central[$v.Name.Substring(18)]=$v.Value}}
    elseif($a -like '*httpLogging*'){$m=if($Arguments[2] -like '-section:*'){$script:iis.Server}else{$script:iis.Apps[$Arguments[2]]};foreach($v in $values){$m[$v.Name]=$v.Value}}
    else{throw "Unexpected set: $a"}
}
function Configure([switch]$DryRun,[switch]$Prompt,[string[]]$Control){
    $script:sequence++;$script:backup=Join-Path $root ('case-'+$script:sequence);$p=@{Action='Configure';Auto=(-not $Prompt);DryRun=$DryRun;BackupPath=$script:backup}
    if($Control){$p.Control=$Control;$p.ControlSpecified=$true}
    Invoke-WelaIisAuditing @p
}
function Row($Report,$Id){@($Report.Results|Where-Object{$_.Id -ceq $Id})[0]}
function Rule($Rules,$Id){@($Rules|Where-Object{$_.Id -ceq $Id})[0]}
try{
    Reset;$r=Invoke-WelaIisAuditing -Action Audit
    Assert ($r.ExitCode -eq 0 -and $r.Status -ceq 'ChangeRequired' -and $script:writes.Count -eq 0 -and $r.ReadyRuleCredit -eq 0) 'Audit reports required changes without writing.'
    Assert ((Rule $r.Rules '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5').State -ceq 'PrerequisitesMissing') 'The WinSxS rule lacks File System auditing and its SACL.'
    $bleed=Rule $r.Rules 'kumade-sigma-scan-iis2bleed';$nemes=Rule $r.Rules 'kumade-sigma-scan-nemesiis'
    Assert (($bleed.Missing -join ' ') -match 'Win32Status' -and ($bleed.Missing -join ' ') -match 'selectiveLogging' -and ($nemes.Missing -join ' ') -notmatch 'Win32Status' -and ($nemes.Missing -join ' ') -match 'UriQuery') 'Each rule names only the fields it reads plus shared settings.'
    $scopes=@($r.Plan.W3c.Scopes)
    Assert ((@($scopes|Where-Object Id -eq 'IisLogging/Site/Default Web Site')[0]).Status -ceq 'FollowsSiteDefaults' -and (@($scopes|Where-Object Id -eq 'IisLogging/Site/Legacy')[0]).Status -ceq 'ChangeRequired') 'Sites inherit siteDefaults unless they override them.'
    Assert ((@($r.Plan.Sacl.Targets|Where-Object Path -eq $autogen)[0]).Status -ceq 'ChangeRequired') 'A failure-only ACE does not satisfy the success requirement.'
    $p=Invoke-WelaIisAuditing -Action Plan;Assert ($p.Action -ceq 'Plan' -and $script:writes.Count -eq 0) 'Plan is read-only.'

    Reset;$r=Configure
    Assert ($r.ExitCode -eq 0 -and $r.Scope -ceq 'iis-exploit-telemetry-only' -and $r.Failed -eq 0) 'Configure succeeds on a supported host.'
    Assert ($script:precedence.Value -eq 1 -and $script:masks[$fs] -eq 3 -and $script:masks[$reg] -eq 1) 'Precedence and success auditing are enabled; an existing failure bit is kept.'
    Assert ($script:writes -contains "sacl:${autogen}:9:66" -and $script:writes -contains "sacl:${webadmin}:1:64") 'Registry and file targets get the exact audit ACEs.'
    Assert ($script:iis.Defaults.logExtFileFlags -ceq 'Date,Time,Cookie,ClientIP,UriStem,HttpStatus,UriQuery,HttpSubStatus,Win32Status' -and $script:iis.Defaults.logTargetW3C -ceq 'ETW,File') 'Missing fields and the file target are added; existing ones keep their order.'
    Assert ($script:iis.Sites[1].Explicit.logExtFileFlags -ceq 'Date,Time,ClientIP,UriStem,UriQuery,HttpStatus,HttpSubStatus,Win32Status' -and -not $script:iis.Sites[0].Explicit.Count) 'Only the overriding site is rewritten.'
    Assert ($script:iis.Server.selectiveLogging -ceq 'LogAll' -and $script:iis.Apps['Legacy/'].selectiveLogging -ceq 'LogAll' -and -not $script:iis.Apps['Default Web Site/'].Count) 'Server logging and the overriding application log every request.'
    Assert ($script:copies -eq 1 -and (Test-Path (Join-Path $backup 'applicationHost.config'))) 'applicationHost.config is copied once before the first IIS change.'
    $journal=@(Get-Content (Join-Path $backup 'before.jsonl')|ConvertFrom-Json)
    Assert ($journal.Count -eq @($r.Results|Where-Object Status -eq 'Applied').Count -and @($journal|Where-Object Kind -eq 'Sacl').Count -eq 2) 'Every applied control has a durable original.'
    Assert (@($r.Rules|Where-Object State -ne 'PrerequisitesObserved').Count -eq 0) 'All four rules have their prerequisites afterwards.'

    $before=$script:writes.Count;$again=Configure
    Assert ($again.ExitCode -eq 0 -and $script:writes.Count -eq $before -and @($again.Results|Where-Object Status -ne 'AlreadyCompliant').Count -eq 0 -and $script:copies -eq 1) 'A second run is idempotent.'

    Reset;$r=Configure -DryRun;Assert ($r.DryRun -and $script:writes.Count -eq 0 -and -not(Test-Path $backup) -and $script:copies -eq 0) 'Dry run changes nothing and creates no backup.'

    Reset;$script:iis.Mode='CentralBinary';$r=Configure
    Assert ($r.ExitCode -eq 1 -and (Row $r 'IisLogging/Central').Status -ceq 'Failed' -and -not @($script:writes|Where-Object{$_ -like '*applicationHost/log*'}).Count) 'Central binary logging is reported, not converted.'
    Assert ($script:iis.Server.selectiveLogging -ceq 'LogAll' -and $script:masks[$fs] -eq 3) 'Other controls still run.'
    Reset;$script:iis.Mode='CentralW3C';$r=Configure
    Assert ($r.ExitCode -eq 0 -and $script:iis.Central.enabled -ceq 'true' -and $script:iis.Central.logExtFileFlags -ceq 'Date,Time,ClientIP,UriStem,UriQuery,HttpStatus,HttpSubStatus,Win32Status' -and -not @($script:writes|Where-Object{$_ -like '*siteDefaults*'}).Count) 'Central W3C logging is configured instead of per-site files.'

    Reset;$script:iis.Module.Global=$false;$script:iis.Module.Server=$false;$a=Invoke-WelaIisAuditing -Action Audit
    $m=@($a.Plan.W3c.Scopes|Where-Object Id -eq 'IisLogging/Module')
    Assert ($a.ExitCode -eq 0 -and $m.Count -eq 1 -and $m[0].Status -ceq 'Blocked' -and $m[0].Diagnostic -match 'not installed' -and $a.Plan.W3c.Status -ceq 'Blocked') 'A missing HTTP Logging role service is reported as blocked.'
    Assert (@($a.Rules|Where-Object{$_.Id -like 'kumade-*' -and ($_.Missing -join ' ') -match 'HttpLoggingModule|HTTP Logging'}).Count -eq 2 -and ((Rule $a.Rules '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5').Missing -join ' ') -notmatch 'HTTP Logging') 'Only the W3C rules depend on the logging module.'
    $r=Configure
    Assert ($r.ExitCode -eq 1 -and (Row $r 'IisLogging/Module').Status -ceq 'Failed' -and $script:iis.Server.selectiveLogging -ceq 'LogAll' -and $script:masks[$fs] -eq 3) 'Configure reports the missing module without installing it and still applies the other settings.'
    Reset;$script:iis.Module.Server=$false;$a=Invoke-WelaIisAuditing -Action Audit
    Assert ((@($a.Plan.W3c.Scopes|Where-Object Id -eq 'IisLogging/Module')[0]).Diagnostic -match 'not enabled') 'An installed but disabled module is distinguished.'

    Reset;$script:installed=$false;$a=Invoke-WelaIisAuditing -Action Audit
    Assert ($a.Plan.Sacl.Status -ceq 'NotInstalled' -and $a.Plan.W3c.Status -ceq 'NotInstalled' -and @($a.Rules|Where-Object State -ne 'NotApplicable').Count -eq 0) 'Hosts without IIS are not applicable.'
    $r=Configure;Assert ($r.ExitCode -eq 0 -and -not @($script:writes|Where-Object{$_ -like 'sacl:*' -or $_ -like 'appcmd:*'}).Count -and (Row $r 'Sacl/Targets').Status -ceq 'Skipped') 'No SACL or IIS change without IIS.'

    Reset;$script:precedence=[pscustomobject]@{KeyExists=$true;ValueExists=$true;Value='1';Type='String'};$r=Configure -Control AuditPolicy
    Assert ($r.ExitCode -eq 1 -and $script:writes -notcontains 'precedence' -and $script:masks[$reg] -eq 0 -and (Row $r 'AuditPolicy/Registry').Status -ceq 'Failed') 'Unknown precedence is preserved and blocks subcategory writes.'

    Reset;$script:promptOn=$webadmin;$script:promptChange={$script:acl[$webadmin]=@([pscustomobject]@{Sid='S-1-5-11';Mask=1;Flags=64;Ordinary=$true;Binary='x'})};$r=Configure -Prompt -Control Sacl
    Assert ((Row $r "Sacl/FileSystem/$webadmin").Status -ceq 'Failed' -and $script:writes -notcontains "sacl:${webadmin}:1:64") 'A descriptor change after the journal refuses the write.'

    $t=[pscustomobject]@{Mask=9;Flags=66}
    foreach($case in @(@{Flags=0x40+2+0x10;Ok=$false},@{Flags=0x40+2+0x08;Ok=$false},@{Flags=0x80+2;Ok=$false},@{Flags=0x40;Ok=$false},@{Flags=0xC2;Ok=$true})){
        Assert ((Test-WelaIisSaclCompliant ([pscustomobject]@{Aces=@([pscustomobject]@{Sid='S-1-1-0';Mask=0x2001F;Flags=$case.Flags;Ordinary=$true})}) $t) -eq $case.Ok) "ACE flags $($case.Flags) compliance."
    }
    Assert (-not (Test-WelaIisSaclCompliant ([pscustomobject]@{Aces=@([pscustomobject]@{Sid='S-1-5-11';Mask=9;Flags=66;Ordinary=$true})}) $t)) 'Another principal does not cover every worker identity.'

    Reset;$r=Configure -Control W3cLogging
    Assert ($r.ExitCode -eq 0 -and $script:masks[$reg] -eq 0 -and -not @($script:writes|Where-Object{$_ -like 'sacl:*'}).Count -and $script:iis.Server.selectiveLogging -ceq 'LogAll') 'Control selection limits changes to IIS logging.'

    Reset;$script:failRead=$true;$a=Invoke-WelaIisAuditing -Action Audit
    Assert ($a.ExitCode -eq 1 -and $a.Status -ceq 'Unknown' -and ($a.Plan.Sacl.Targets[0].Diagnostic -match 'SeSecurityPrivilege')) 'An unreadable SACL is unknown, not compliant.'

    Assert ((Get-WelaIisMergedFlags 'Date, Time ,Cookie' @('Date','ClientIP')) -ceq 'Date,Time,Cookie,ClientIP') 'Flag merging trims, keeps and appends.'
    foreach($action in @('Audit','Plan')){foreach($option in @('Auto','DryRun','BackupPath','ControlSpecified')){
        $a=@{Action=$action};$a[$option]=$(if($option -eq 'BackupPath'){'unused'}else{$true});$threw=$false;try{Invoke-WelaIisAuditing @a}catch{$threw=$true};Assert $threw 'Read-only actions reject mutation-only options.'
    }}
}finally{Remove-Item -LiteralPath $root -Recurse -Force}
Write-Host "PASS: $count IIS exploit telemetry assertions."
exit 0
