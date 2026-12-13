# Native outgoing NTLM test for a disposable GitHub-hosted Windows runner. It writes
# RestrictSendingNTLMTraffic with the real registry provider and restores the original value.
param([switch]$AllowDisposableAuditWrite)
$ErrorActionPreference = 'Stop'
if (-not $AllowDisposableAuditWrite -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Explicit opt-in on a disposable GitHub-hosted Windows runner is required.' }
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../WELA.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($functionName in @('Get-WelaOutgoingNtlmState', 'Set-WelaOutgoingNtlmAudit')) {
    $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
$name = 'RestrictSendingNTLMTraffic'
$count = 0
function Assert($Value, $Message) { if (-not $Value) { throw "FAILED: $Message" }; $script:count++ }
function Current { (Get-ItemProperty -LiteralPath $path).$name }
function SetValue($Value) {
    if ($null -eq $Value) { Remove-ItemProperty -LiteralPath $path -Name $name -ErrorAction SilentlyContinue }
    else { Set-ItemProperty -LiteralPath $path -Name $name -Value $Value -Type DWord }
}
$original = Current
try {
    foreach ($initial in @($null, 0)) {
        SetValue $initial
        Set-WelaOutgoingNtlmAudit -Auto
        $after = Current
        Assert ($after -is [int] -and $after -eq 1) "Auto sets Audit all (1) from '$initial' (got '$after')."
        Assert ((Get-Item -LiteralPath $path).GetValueKind($name) -eq 'DWord') 'The value is a DWORD.'
    }
    SetValue 2
    Set-WelaOutgoingNtlmAudit -Auto
    Assert ((Current) -eq 2) 'Auto keeps an existing Deny all (2).'
    SetValue 1
    Set-WelaOutgoingNtlmAudit -Auto
    Assert ((Current) -eq 1) 'Audit all (1) is left in place.'
} finally {
    SetValue $original
}
Assert ((Current) -eq $original) 'The original value is restored.'
Write-Output "PASS: $count native outgoing NTLM assertions (original value: $(if ($null -eq $original) { 'not set' } else { $original }))."
exit 0
