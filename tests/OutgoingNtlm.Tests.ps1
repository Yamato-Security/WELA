# Safe unit regressions for outgoing NTLM auditing: load the functions without dispatching WELA and
# mock every registry read and write. RestrictSendingNTLMTraffic: 0 Allow all, 1 Audit all, 2 Deny all.
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../WELA.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($functionName in @('Get-WelaOutgoingNtlmState', 'Confirm-WelaOutgoingNtlmAudit', 'Set-WelaOutgoingNtlmAudit')) {
    $definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName }, $true)
    if (-not $definition) { throw "Missing function $functionName" }
    . ([scriptblock]::Create($definition.Extent.Text))
}
$script:assertions = 0
function Assert-Equal($Actual, $Expected, [string]$Message) {
    if ($Actual -cne $Expected) { throw "$Message. Expected '$Expected', got '$Actual'." }
    $script:assertions++
}
function Assert-True($Value, [string]$Message) { Assert-Equal ([bool]$Value) $true $Message }
function Printed([string]$Pattern) { @($script:out | Where-Object { $_ -match $Pattern }).Count -gt 0 }
function Reset-Policy($Value) {
    $script:value = $Value
    $script:writes = 0
    $script:prompts = 0
    $script:keyExists = $true
    $script:readFails = $false
    $script:writeFails = $false
    $script:ignoreWrite = $false
    $script:changeDuringPrompt = $false
    $script:changeOnSecondRead = $false
    $script:reads = 0
    $script:response = ''
    $script:out = New-Object System.Collections.Generic.List[string]
}
function Write-Host { param([Parameter(Position = 0)]$Object, $ForegroundColor) $script:out.Add([string]$Object) }
function Test-Path { param($LiteralPath, $ErrorAction) return $script:keyExists }
function Get-ItemProperty {
    param($LiteralPath, $ErrorAction)
    $script:reads++
    if ($script:changeOnSecondRead -and $script:reads -eq 2) { $script:value = 2 }
    if ($script:readFails) { throw 'Access denied' }
    if ($null -eq $script:value) { return [pscustomobject]@{} }
    return [pscustomobject]@{ RestrictSendingNTLMTraffic = $script:value }
}
function New-Item { param($Path, [switch]$Force, $ErrorAction) $script:keyExists = $true }
function Set-ItemProperty {
    param($LiteralPath, $Name, $Value, $Type, $ErrorAction)
    if ($script:writeFails) { throw 'Access denied' }
    if ($Name -cne 'RestrictSendingNTLMTraffic' -or $Value -ne 1 -or $Type -cne 'DWord') { throw "Unexpected write: $Name=$Value ($Type)" }
    $script:writes++
    if (-not $script:ignoreWrite) { $script:value = [int]$Value }
}
function Read-Host {
    param($Prompt)
    $script:prompts++
    $script:lastPrompt = $Prompt
    if ($script:changeDuringPrompt) { $script:value = 2 }
    return $script:response
}
function Assert-Failure([scriptblock]$Call, $Pattern) {
    try { & $Call } catch {
        Assert-True ($_.Exception.Message -match $Pattern) "Unexpected error: $_"
        return
    }
    throw "Expected a terminating error matching '$Pattern'."
}

# Not configured and Allow all become Audit all, with and without prompts.
foreach ($initial in @($null, 0)) {
    Reset-Policy $initial
    Set-WelaOutgoingNtlmAudit -Auto
    Assert-Equal $script:value 1 "Auto sets Audit all from '$initial'"
    Assert-Equal $script:prompts 0 'Auto does not prompt'
    Assert-True (Printed '^\[OK\] Outgoing NTLM traffic: Audit all \(1\)') 'The verified change is reported'

    Reset-Policy $initial
    Set-WelaOutgoingNtlmAudit
    Assert-Equal $script:value 1 "Enter accepts Audit all from '$initial'"
    Assert-True ($script:lastPrompt -match '\(Y/n\)$') 'Ordinary changes default to Yes'

    Reset-Policy $initial
    $script:response = 'n'
    Set-WelaOutgoingNtlmAudit
    Assert-Equal $script:writes 0 "Declining leaves '$initial' unchanged"
}

# Audit all is left alone.
Reset-Policy 1
Set-WelaOutgoingNtlmAudit -Auto
Assert-Equal $script:writes 0 'Audit all is not rewritten'
Assert-True (Printed 'already Audit all') 'Audit all is reported as already set'

# Deny all is never replaced by -Auto and needs an explicit yes interactively.
Reset-Policy 2
Set-WelaOutgoingNtlmAudit -Auto
Assert-Equal $script:value 2 'Auto keeps Deny all'
Assert-Equal $script:prompts 0 'Auto does not prompt for Deny all'
Assert-True ((Printed '^\[WARN\] .*Deny all \(2\)') -and (Printed 'Set-ItemProperty .*RestrictSendingNTLMTraffic -Value 1')) 'Auto warns and prints the command to switch to Audit all'

foreach ($answer in @('', 'n', 'N', 'yes')) {
    Reset-Policy 2
    $script:response = $answer
    Set-WelaOutgoingNtlmAudit
    Assert-Equal $script:value 2 "Answer '$answer' keeps Deny all"
    Assert-True ($script:lastPrompt -match '\(y/N\)$') 'Replacing Deny all defaults to No'
}
foreach ($answer in @('y', 'Y')) {
    Reset-Policy 2
    $script:response = $answer
    Set-WelaOutgoingNtlmAudit
    Assert-Equal $script:value 1 "Answer '$answer' replaces Deny all with Audit all"
}

# Unrecognized values and non-DWORD data are reported, not overwritten.
foreach ($odd in @(3, '1', 'Deny')) {
    Reset-Policy $odd
    Set-WelaOutgoingNtlmAudit -Auto
    Assert-Equal $script:writes 0 "Unrecognized value '$odd' is left unchanged"
    Assert-True (Printed 'unrecognized value') 'The unrecognized value is reported'
}

# A policy refresh must invalidate an earlier decision, even with -Auto.
foreach ($initial in @($null,0)) {
    Reset-Policy $initial
    $script:changeDuringPrompt = $true
    Assert-Failure { Set-WelaOutgoingNtlmAudit } 'policy changed'
    Assert-Equal $script:writes 0 'Enter cannot overwrite a new deny policy'
    Assert-Equal $script:value 2 'Deny is preserved after a concurrent refresh'
    Reset-Policy $initial
    $script:changeOnSecondRead = $true
    Assert-Failure { Set-WelaOutgoingNtlmAudit -Auto } 'policy changed'
    Assert-Equal $script:writes 0 'Auto rechecks policy before the write'
    Assert-Equal $script:value 2 'Auto preserves a new deny policy'
}

# Errors reach the caller so automation cannot mistake a failed write for success.
Reset-Policy 0
$script:readFails = $true
Assert-Failure { Set-WelaOutgoingNtlmAudit -Auto } 'Outgoing NTLM auditing: Access denied'
Assert-Equal $script:writes 0 'An unreadable state is not changed'

Reset-Policy 0
$script:writeFails = $true
Assert-Failure { Set-WelaOutgoingNtlmAudit -Auto } 'Outgoing NTLM auditing: Access denied'

Reset-Policy 0
$script:ignoreWrite = $true
Assert-Failure { Set-WelaOutgoingNtlmAudit -Auto } 'Outgoing NTLM auditing: Read-back did not confirm'

# A missing MSV1_0 key is created before writing.
Reset-Policy $null
$script:keyExists = $false
Set-WelaOutgoingNtlmAudit -Auto
Assert-Equal $script:value 1 'A missing key is created and set'

# -WhatIf changes nothing and asks nothing.
Reset-Policy 2
$script:response = 'y'
Set-WelaOutgoingNtlmAudit -WhatIf
Assert-Equal $script:value 2 '-WhatIf keeps Deny all'
Assert-Equal $script:prompts 0 '-WhatIf does not prompt'

# configure no longer writes RestrictSendingNTLMTraffic through the generic registry list.
$configure = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'ConfigureAuditSettings' }, $true).Extent.Text
Assert-True ($configure -notmatch 'RestrictSendingNTLMTraffic') 'configure does not hard-code RestrictSendingNTLMTraffic'
Assert-True ($configure -match 'Set-WelaOutgoingNtlmAudit -Auto:\$Auto') 'configure calls Set-WelaOutgoingNtlmAudit'
Assert-True ($configure -match 'Name = "AuditReceivingNTLMTraffic"; Value = 2') 'Incoming NTLM auditing is unchanged'

Write-Output "PASS: $script:assertions outgoing NTLM assertions (mocked registry)."
exit 0
