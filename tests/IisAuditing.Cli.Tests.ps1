$ErrorActionPreference='Stop';$repo=Split-Path $PSScriptRoot -Parent;$engine=(Get-Process -Id $PID).Path;$count=0
$root=Join-Path ([IO.Path]::GetTempPath()) ('wela-iis-cli-'+[guid]::NewGuid().ToString('N'))
$cases=@(
 @{Args=@('iis-auditing','-Help');Code=0;Pattern='NemesIIS'},
 @{Args=@('iis-auditing','-IisAuditAction','Configure','-IisAuditControl','Sacl','-DryRun','-Help');Code=0;Pattern='IIS2Bleed'},
 @{Args=@('configure','-IisAuditAction','Configure');Code=1;Pattern='require iis-auditing'},
 @{Args=@('process-commandline','-IisAuditControl','Sacl');Code=1;Pattern='require iis-auditing'},
 @{Args=@('iis-auditing','-ProcessCommandlineAction','Plan');Code=1;Pattern='requires process-commandline|dedicated options'},
 @{Args=@('iis-auditing','-OutgoingNtlmMode','Deny');Code=1;Pattern='dedicated options'},
 @{Args=@('iis-auditing','-Profile','wela-2.2.0');Code=1;Pattern='dedicated options'},
 @{Args=@('iis-auditing','-Auto');Code=1;Pattern='options require'},
 @{Args=@('iis-auditing','-DryRun');Code=1;Pattern='options require'},
 @{Args=@('iis-auditing','-BackupPath',$root);Code=1;Pattern='options require'},
 @{Args=@('iis-auditing','-IisAuditControl','Sacl');Code=1;Pattern='options require'},
 @{Args=@('iis-auditing','-IisAuditAction','Plan','-IisAuditControl','W3cLogging');Code=1;Pattern='options require'},
 @{Args=@('iis-auditing','-IisAuditAction','Configure','-IisAuditControl','Everything');Code=1;Pattern='IisAuditControl'},
 @{Args=@('iis-auditing','-Help','-ProviderAction','Configure');Code=1;Pattern='dedicated options'},
 @{Args=@('iis-auditing','-IisAuditAction','Configure','-Typo');Code=1;Pattern='Unsupported trailing arguments'}
)
foreach($case in $cases){$prior=$ErrorActionPreference;try{$ErrorActionPreference='Continue';$text=@(&$engine -NoLogo -NoProfile -NonInteractive -File "$repo/WELA.ps1" @($case.Args) 2>&1);$code=$LASTEXITCODE}finally{$ErrorActionPreference=$prior};if(($code -eq 0) -ne ($case.Code -eq 0) -or ($text -join "`n") -notmatch $case.Pattern){throw "CLI failed: $($case.Args -join ' ') -> $code / $($text -join ' ')"};$count++}
if(Test-Path $root){throw 'Refused CLI input created unexpected output.'}
Write-Host "PASS: $count IIS exploit telemetry CLI guards."
exit 0
