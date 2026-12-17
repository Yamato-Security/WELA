param (
    [string]$Cmd,
    [string]$OutType = "std",
    [switch]$Debug,
    [string]$Baseline,
    [switch]$Auto,
    [switch]$Help,
    [string]$Action = "Configure",
    [string[]]$Control,
    [string]$Backup,
    [switch]$IncludeNoisy,
    [switch]$MigrateServiceAuditing
)

$WELAVersion     = "3.1.1"
$WELAReleaseName = "IIS Armageddon Release"

# 実行時のカレントディレクトリに依存しないよう、すべてスクリプトの場所を基準にする
$ScriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$BaselineConfigPath = Join-Path $ScriptRoot "config/baselines.json"
$SecurityRulesPath  = Join-Path $ScriptRoot "config/security_rules.json"
$EidMappingPath     = Join-Path $ScriptRoot "config/eid_subcategory_mapping.csv"
$AuditpolTxtPath    = Join-Path $ScriptRoot "auditpol.txt"
$SaclTargetsPath    = Join-Path $ScriptRoot "config/audit_sacl_targets.json"
$SaclRulesPath      = Join-Path $ScriptRoot "config/audit_sacl_rules.csv"

# Single-file releases replace the next line with the config files that WELA
# reads (tools/build_single_file.py). A file in the config folder beside the
# script takes precedence, including files that update-rules downloads.
$WelaEmbeddedConfig = @{}
$WelaConfigNotices = @{}

function Get-WelaConfigText {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction Stop) {
        $name = Split-Path -Leaf $Path
        if ($script:WelaEmbeddedConfig.ContainsKey($name) -and -not $script:WelaConfigNotices.ContainsKey($name)) {
            $script:WelaConfigNotices[$name] = $true
            Write-Host "[INFO] Using $Path instead of the copy built into WELA.ps1." -ForegroundColor DarkYellow
        }
        $text = Get-Content -LiteralPath $Path -Encoding UTF8 -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($text)) { throw "Empty config file: $Path" }
        return $text
    }
    $name = Split-Path -Leaf $Path
    if ($script:WelaEmbeddedConfig.ContainsKey($name)) { return $script:WelaEmbeddedConfig[$name] }
    throw "Missing config: $Path. Run './WELA.ps1 update-rules' to download it, or reinstall WELA."
}

class WELA {
    static [array] $Levels = @('critical', 'high', 'medium', 'low', 'informational')
    [string] $Category
    [string] $SubCategory
    [string] $PolicyGuid = ""
    [string] $CurrentSetting = ""
    [array] $Rules
    [hashtable] $RulesCount
    [string] $DefaultSetting = ""
    [string] $RecommendedSetting = ""
    [string] $Volume = ""
    [string] $Note = ""

    WELA([string] $Category, [string] $SubCategory, [String] $CurrentSetting, [array] $Rules) {
        $this.Category = $Category
        $this.SubCategory = $SubCategory
        $this.CurrentSetting = $CurrentSetting
        $this.Rules = $Rules
        $this.RulesCount = @{'critical' = 0; 'high' = 0; 'medium' = 0; 'low' = 0; 'informational' = 0}
    }


    WELA([string] $Category, [string] $SubCategory, [string] $CurrentSetting, [array] $Rules, [string] $DefaultSetting, [string] $RecommendedSetting, [string] $Volume, [string] $Note) {
        $this.Category = $Category
        $this.SubCategory = $SubCategory
        $this.CurrentSetting = $CurrentSetting
        $this.Rules = $Rules
        $this.DefaultSetting = $DefaultSetting
        $this.RecommendedSetting = $RecommendedSetting
        $this.Volume = $Volume
        $this.Note = $Note
        $this.RulesCount = @{'critical' = 0; 'high' = 0; 'medium' = 0; 'low' = 0; 'informational' = 0}
    }

    [void] CountByLevel() {
        $this.RulesCount = @{}
        foreach ($level in [WELA]::Levels) {
            $this.RulesCount[$level] = @($this.Rules | Where-Object { $_.level -eq $level }).Count
        }
    }

    [void] Output([string] $Format) {
        switch ($Format.ToLower()) {
            "std" {
                # -contains は文字列に対しては完全一致なので、部分一致には -like を使う
                $color = if ($this.CurrentSetting -eq "Enabled" -or $this.CurrentSetting -like "*Success*" -or $this.CurrentSetting -like "*Failure*") { "Green" }
                         elseif ($this.CurrentSetting -eq "Unknown") { "DarkYellow" }
                         else { "Red" }
                $ruleCounts = ""
                $logEnabled = $this.CurrentSetting
                $nonZeroLevels = ($this.RulesCount.Values | Where-Object { $_ -ne 0 }).Count
                if ($nonZeroLevels -eq 0) {
                    $ruleCounts = "(no rules)"
                    $color = "DarkYellow"
                } else {
                    $ruleCounts = "$($logEnabled) ("
                    foreach ($level in [WELA]::Levels) {
                        $count = $this.RulesCount[$level]
                        if (-not $count) {
                            $count = 0 # 明示的に0を設定しないと空文字列に変換されるため
                        }
                        if ($level -eq "informational") {
                            $ruleCounts += "info: $([string]$count)"
                        } else {
                            $ruleCounts += "$($level): $($count), "
                        }
                    }
                    $ruleCounts += ")"
                }
                if ($this.SubCategory) {
                    Write-Host "  - $($this.SubCategory): $ruleCounts" -ForegroundColor $color
                } else {
                    Write-Host "  - $($ruleCounts)" -ForegroundColor $color
                }
                if ($this.DefaultSetting) {
                    Write-Host "    - Default Setting: $($this.DefaultSetting)"
                }
                if ($this.CurrentSetting) {
                    Write-Host "    - Current Setting: $($this.CurrentSetting)"
                }
                if ($this.RecommendedSetting) {
                    Write-Host "    - Recommended Setting: $($this.RecommendedSetting)"
                }
                if ($this.Volume) {
                    Write-Host "    - Volume: $($this.Volume)"
                }
                if ($this.Note) {
                    Write-Host "    - Note: $($this.Note)"
                }

            }
            default {
                Write-Error "Invalid output format specified."
            }
        }
    }
}

function ApplyRules {
    # 指定されたサブカテゴリGUIDを持つルールを抜き出すだけの関数。
    # applicable の更新は BuildAuditResult 側でカテゴリ横断のORとして行う。
    param (
        [array] $rules,
        [string] $guid
    )
    return ,@($rules | Where-Object { $_.subcategory_guids -contains $guid }) # 暗黙の型変換でPSCustomObjectに変換されてしまうため、型を明示
}


function RuleFilter {
    # 指定された条件をすべて満たすルールだけを通す(AND)。
    # 空の条件は「指定なし」として無視するが、条件が1つも無い場合は何も通さない。
    [OutputType([bool])]
    param (
        [pscustomobject] $rule,
        [array] $category_eids,
        [array] $category_channels,
        [string] $category_guid
    )
    $hasCriteria = $false

    if ($category_channels.Count -gt 0) {
        $hasCriteria = $true
        if (-not ($rule.channel | Where-Object { $category_channels -contains $_ })) {
            return $false
        }
    }
    if ($category_eids.Count -gt 0) {
        $hasCriteria = $true
        # event_ids を持たないルールは、EIDで絞られたカテゴリには属さない
        if (-not ($rule.event_ids | Where-Object { $category_eids -contains $_ })) {
            return $false
        }
    }
    if ($category_guid) {
        $hasCriteria = $true
        if (-not ($rule.subcategory_guids | Where-Object { $category_guid -eq $_ })) {
            return $false
        }
    }
    return $hasCriteria
}

function CheckRegistryValue {
    param (
        [string]$registryPath,
        [string]$valueName,
        [int]$expectedValue
    )

    try {
        $value = Get-ItemProperty -Path $registryPath -Name $valueName -ErrorAction Stop
        if ($value.$valueName -eq $expectedValue) {
            return $true
        } else {
            return $false
        }
    } catch {
        return $false
    }
}

function GetAuditpol {
    # auditpol /r の出力は CRCRLF や chcp の行が混ざるため、行数の決め打ちはせず
    # 「GUIDらしき列を持つ行」だけを拾う。権限不足時のエラー行なども自然に無視される。
    $mapping = @{}
    if (-not (Test-Path -LiteralPath $script:AuditpolTxtPath -ErrorAction Stop)) {
        Write-Host "[ERROR] Audit policy output not found: $script:AuditpolTxtPath" -ForegroundColor Red
        return $mapping
    }
    Get-Content -LiteralPath $script:AuditpolTxtPath -ErrorAction Stop | ForEach-Object {
        if ([string]::IsNullOrWhiteSpace($_)) {
            return
        }
        $columns = $_ -split ','
        if ($columns.Count -lt 5) {
            return  # ヘッダ行や "Active code page: 437"、エラーメッセージなど
        }
        $guid = $columns[3].Trim() -replace '^\{|\}$', ''  # 波括弧を削除
        if ($guid -notmatch '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$') {
            return
        }
        $inclusionSetting = $columns[4].Trim()
        if ($inclusionSetting) {
            $mapping[$guid] = $inclusionSetting
        }
    }
    return $mapping
}

function TestWindows {
    # Windows PowerShell 5.1 には $IsWindows が無いが、その場合は必ず Windows
    return ($null -eq $IsWindows) -or $IsWindows
}

function TestAdministrator {
    if (-not (TestWindows)) {
        return $true  # 非Windows(検証用)ではチェックしない
    }
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function CollectAuditpol {
    # auditpol の出力を取得する。取得できたかどうかを返す。
    param ([switch] $UseCached)

    if ($UseCached) {
        return (Test-Path -LiteralPath $script:AuditpolTxtPath -ErrorAction Stop)
    }
    try {
        Start-Process -FilePath "cmd.exe" `
                      -ArgumentList "/c chcp 437 & auditpol /get /category:* /r" `
                      -NoNewWindow -Wait -RedirectStandardOutput $script:AuditpolTxtPath -ErrorAction Stop
    } catch {
        Write-Host "[ERROR] Failed to run auditpol: $_" -ForegroundColor Red
        return $false
    }
    if (-not (Test-Path -LiteralPath $script:AuditpolTxtPath -ErrorAction Stop)) {
        return $false
    }
    # 権限不足などで1件も取得できていないケースを検出する
    if ((GetAuditpol).Count -eq 0) {
        Write-Host "[ERROR] auditpol returned no subcategories. Administrator privileges are required." -ForegroundColor Red
        return $false
    }
    return $true
}

function AsArray {
    # ConvertFrom-Json returns $null for an absent property and a bare scalar for
    # a single-element array, so normalise before handing anything to RuleFilter.
    param ($value)
    if ($null -eq $value) {
        return @()
    }
    return , @($value)
}

function GetBaselineConfig {
    return Get-WelaConfigText $script:BaselineConfigPath | ConvertFrom-Json -ErrorAction Stop
}

function GetBaselineNames {
    return @((GetBaselineConfig).baselines.PSObject.Properties.Name)
}

function BuildAuditResult {
    param (
        [object[]] $all_rules,
        [string]   $Baseline,
        [array]    $enabledguid
    )

    $config = GetBaselineConfig

    # ベースライン名は大文字小文字を無視して解決する
    $baselineName = $config.baselines.PSObject.Properties.Name |
            Where-Object { $_ -eq $Baseline } |
            Select-Object -First 1
    if (-not $baselineName) {
        throw "Unknown baseline '$Baseline'. Available: $($config.baselines.PSObject.Properties.Name -join ', ')"
    }
    $settings = $config.baselines.$baselineName

    $auditpol = GetAuditpol
    $auditResult = @()

    foreach ($item in $config.catalog) {
        $setting = $settings.($item.id)
        if (-not $setting) {
            throw "Baseline '$baselineName' has no entry for catalog id '$($item.id)'."
        }

        # 現在の設定と、そのサブカテゴリ/チャネルが有効かどうかを決める
        switch ($item.currentSetting.type) {
            "static" {
                $enabled = $true
                $current = $item.currentSetting.value
            }
            "auditpol" {
                $enabled = $enabledguid -contains $item.select.guid
                $current = $auditpol[$item.select.guid]
            }
            "channel" {
                # レジストリの Enabled 値はマニフェストの既定値のままだと存在しないことがあり、
                # 「値が無い」を無効と解釈すると既定で有効なチャネルを誤判定する。
                # また役割未導入でチャネル自体が無い場合と無効化されている場合も区別できないため、
                # 実際のチャネル状態を Get-WinEvent から取得する。
                $logInfo = $null
                try {
                    # Windows 以外や役割未導入の環境では取得できないので、その場合は判定不能とする
                    $logInfo = Get-WinEvent -ListLog $item.currentSetting.channel -ErrorAction Stop
                } catch {
                    $logInfo = $null
                }
                if ($null -eq $logInfo) {
                    $enabled = $false
                    $current = "Unknown"
                } else {
                    $enabled = [bool]$logInfo.IsEnabled
                    $current = if ($enabled) { "Enabled" } else { "Disabled" }
                }
            }
            "registry" {
                # 64bit/32bit でレジストリビューが分かれる設定があるため、いずれかで有効なら有効とみなす
                $enabled = $false
                foreach ($path in (AsArray $item.currentSetting.paths)) {
                    if (CheckRegistryValue -registryPath $path `
                                           -valueName $item.currentSetting.name `
                                           -expectedValue $item.currentSetting.value) {
                        $enabled = $true
                        break
                    }
                }
                $current = if ($enabled) { "Enabled" } else { "Disabled" }
            }
            default {
                throw "Unknown currentSetting type '$($item.currentSetting.type)' for catalog id '$($item.id)'."
            }
        }

        # 該当するルールを抽出する
        if ($item.select.type -eq "guid") {
            $rules = ApplyRules -rules $all_rules -guid $item.select.guid
        } else {
            $eids     = AsArray $item.select.eventIds
            $channels = AsArray $item.select.channels
            $guid     = $item.select.guid
            $rules    = $all_rules | Where-Object { RuleFilter $_ $eids $channels $guid }
        }

        # 1つのルールは複数カテゴリに属しうるので、有効なカテゴリが1つでもあれば
        # 利用可能とする(OR)。カテゴリごとに上書きすると最後のカテゴリで結果が決まってしまう。
        if ($enabled) {
            $rules | ForEach-Object { $_.applicable = $true }
        }
        if ($setting.ideal) {
            $rules | ForEach-Object { $_.ideal = $true }
        }

        $auditResult += [WELA]::New(
                $item.category,
                $item.subCategory,
                $current,
                [array]$rules,
                $setting.defaultSetting,
                $setting.recommendedSetting,
                $setting.volume,
                $setting.note
        )
        $auditResult[-1].PolicyGuid = $item.select.guid
    }

    # どのカテゴリにも該当しなかったルールを取りこぼさない。
    # 集計対象から黙って消えると、利用率の分母がルール総数と合わなくなる。
    $covered = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($entry in $auditResult) {
        foreach ($rule in $entry.Rules) {
            [void]$covered.Add($rule.id)
        }
    }
    $uncovered = @($all_rules | Where-Object { -not $covered.Contains($_.id) })
    if ($uncovered.Count -gt 0) {
        $auditResult += [WELA]::New(
                "Uncategorized",
                "",
                "Unknown",
                $uncovered,
                "",
                "",
                "",
                "Rules whose channel or subcategory is not covered by this baseline. WELA cannot tell whether these logs are enabled."
        )
    }

    return $auditResult
}



# Verification is read-only. Never invoke configure-sacl, reg load, or auditpol /set
# from this path. A cached auditpol report cannot establish a live object's SACL.
function Get-WelaSaclPolicies {
    $policies = @{}
    foreach ($name in $script:WelaSaclPolicyGuids.Keys) {
        try {
            $mask = Get-WelaIisAuditPolicyMask $script:WelaSaclPolicyGuids[$name]
            $policies[$name] = if ($mask -band 1) { 'Success' } elseif ($mask -band 2) { 'FailureOnly' } else { 'Off' }
        } catch { $policies[$name] = 'Unknown' }
    }
    return $policies
}

function Test-WelaDefenderServiceTarget {
    # Only the stock templates and exact keys Windows protects are in scope.
    param($Target)
    if ($Target.Group -ne 'default' -or $Target.Kind -ne 'Registry' -or $Target.Mask -ne 2) { return $false }
    if ($Target.Key -eq "$script:WelaServicesRoot\*\Parameters" -and $Target.Flags -eq 192) {
        return ($Target.Display -in "$script:WelaServicesRoot\WdFilter\Parameters","$script:WelaServicesRoot\WdNisSvc\Parameters")
    }
    return ($Target.Key -eq "$script:WelaServicesRoot\*\Instances" -and $Target.Flags -eq 194 -and
        $Target.Display -eq "$script:WelaServicesRoot\WdFilter\Instances")
}

function Test-WelaInheritedServiceAudit {
    param($Aces, $Target)
    return (@($Aces | Where-Object { ($_.Flags -band 0x10) -and ($_.Mask -band $Target.Mask) }).Count -gt 0)
}

function Read-WelaSaclObjects {
    param($Objects, $Policies)
    foreach ($target in $Objects) {
        $state = $target.Status
        $detail = $target.Detail
        $covered = 0
        $failure = 0
        if (-not $state) {
            try {
                $aces = @(Read-WelaIisSaclAces $target)
                # The reviewed detections require successful operations. A failure-only
                # ACE cannot generate 4657 or 4663. Only compare the required rights.
                $covered = Get-WelaIisSaclMask $aces ($target.Flags -band 0x7F)
                if ($target.Flags -band 0x80) { $failure = Get-WelaIisSaclMask $aces ($target.Flags -band 0xBF) }
                $state = if (($covered -band $target.Mask) -eq $target.Mask) { 'Present' } else { 'Missing' }
                # Read-only inspection cannot prove that a write would be denied.
                # Keep the exception visible and never count it as a verified key.
                if ($state -eq 'Missing' -and (Test-WelaDefenderServiceTarget $target) -and
                    -not (Test-WelaInheritedServiceAudit $aces $target)) {
                    $state = 'ProtectedScope'
                    $detail = 'Defender exception. SetValue auditing missing. Write access was not tested.'
                }
            } catch {
                $state = Get-WelaSaclErrorState $_.Exception
                $detail = $_.Exception.GetBaseException().Message
            }
        }
        [pscustomobject]@{
            Key = $target.Key; Group = $target.Group; Kind = $target.Kind; Object = $target.Display
            Rights = $target.Rights; SuccessMask = $covered; FailureMask = $failure; Sacl = $state
            Policy = $Policies[$target.Kind]; Detail = $detail
        }
    }
}

function Get-WelaSaclObservations {
    param($Config, $Policies)
    $definitions = @(Get-WelaSaclDefinitions $Config -IncludeNoisy -Inspect)
    Read-WelaSaclObjects (Get-WelaSaclObjects $definitions) $Policies
    $perUser = @($definitions | Where-Object User)
    foreach ($userProfile in @(Get-WelaUserProfiles)) {
        # Default is a template, never a logged-on principal.
        if ($userProfile.Sid -eq 'DEFAULT') { continue }
        $root = if ($userProfile.Loaded) { $userProfile.Sid } else { '' }
        Read-WelaSaclObjects (Get-WelaSaclObjects $perUser $userProfile $root) $Policies
    }

    # The separate configure-iis command owns these dynamic, versioned objects.
    # The read-only check does not change web-server settings.
    $iis = @()
    $errorMessage = ''
    try {
        if (Test-WelaIisWebService) { $iis = @(Get-WelaIisSaclTargets) }
    } catch { $errorMessage = $_.Exception.Message }
    foreach ($kind in 'Registry','FileSystem') {
        $key = if ($kind -eq 'Registry') { 'iis:AutoGenKeys' } else { 'iis:WebAdmin' }
        $targets = @($iis | Where-Object { $_.Kind -eq $kind })
        if ($targets.Count) {
            foreach ($target in $targets) {
                $target | Add-Member -NotePropertyName Key -NotePropertyValue $key
                $target | Add-Member -NotePropertyName Group -NotePropertyValue 'configure-iis'
            }
            Read-WelaSaclObjects $targets $Policies
        } else {
            [pscustomobject]@{
                Key = $key; Group = 'configure-iis'; Kind = $kind; Object = $key
                Rights = ''; SuccessMask = 0; FailureMask = 0; Policy = $Policies[$kind]
                Sacl = $(if ($errorMessage) { 'Unknown' } else { 'Absent' }); Detail = $errorMessage
            }
        }
    }
}

function Get-WelaSaclRuleResults {
    param($Rules, $Observations, $Policies, $Mappings, [string]$Unavailable)
    $byTarget = @{}
    foreach ($item in $Observations) {
        if (-not $byTarget.ContainsKey($item.Key)) { $byTarget[$item.Key] = [Collections.Generic.List[object]]::new() }
        $byTarget[$item.Key].Add($item)
    }
    $byId = @{}
    foreach ($mapping in $Mappings) {
        if (-not $mapping.Id -or $byId.ContainsKey($mapping.Id)) { throw 'Missing or duplicate SACL rule ID.' }
        $byId[$mapping.Id] = $mapping
    }
    foreach ($rule in $Rules) {
        $m = $byId[$rule.id]
        $status = 'Unknown'
        $why = $Unavailable
        $policyGuid = $null
        $missing = [Collections.Generic.List[string]]::new()
        $present = 0
        $excluded = [Collections.Generic.List[string]]::new()
        $absent = 0
        $unreadable = 0
        $policyOff = 0
        $mapped = $m -and $m.Title -ceq $rule.title -and $m.EventIds -eq (($rule.event_ids | Sort-Object -Unique) -join '|')
        # Only explicitly reviewed non-file/registry rules retain the baseline
        # policy result. An empty target list alone must never grant credit.
        if ($mapped -and $m.PolicyOnly -eq 'true' -and -not ($m.Targets -or $m.Rights -or $m.AlternateEvent)) {
            $status = 'PolicyOnly'
            $why = $m.Limitation
        } elseif ($Unavailable) { $status = 'Unknown' }
        elseif (-not $mapped) {
            $status = 'Unmapped'
            $why = 'New or changed rule. Review the object and required rights.'
        } elseif ($m.AlternateEvent -eq '5145' -and $rule.event_ids -contains '5145' -and $Policies.DetailedFileShare -eq 'Success') {
            # BlueSky has an independent OR branch for 5145 that needs no object SACL.
            $status = 'Alternative'
            $policyGuid = $script:WelaSaclPolicyGuids.DetailedFileShare
            $why = 'Detailed File Share success auditing supplies the alternative Security 5145 branch only.'
        } elseif (-not $m.Targets) {
            $status = 'ManualReview'
            $why = $m.Limitation
        } else {
            foreach ($key in ($m.Targets -split '\|')) {
                if (-not $byTarget.ContainsKey($key)) {
                    if (-not ([Environment]::Is64BitOperatingSystem) -and $key -match '\\Wow6432Node\\|%ProgramFiles\(x86\)%') { continue }
                    $unreadable++
                    $missing.Add("Unknown $key")
                    continue
                }
                foreach ($row in $byTarget[$key]) {
                    if ($row.Sacl -eq 'Absent') { $absent++; continue }
                    if ($row.Sacl -notin 'Present','Missing','ProtectedScope' -or $row.Policy -eq 'Unknown') {
                        $unreadable++
                        $missing.Add("Unverified $($row.Object)")
                        continue
                    }
                    if ($row.Policy -ne 'Success') {
                        $policyOff++
                        $missing.Add("$($row.Kind) success auditing disabled")
                        continue
                    }
                    if ($row.Sacl -eq 'ProtectedScope' -and $m.Rights -eq 'SetValue') {
                        $excluded.Add($row.Object)
                        continue
                    }
                    if (Test-WelaAuditRulePresent $row $m.Rights) {
                        $present++
                        $policyGuid = $script:WelaSaclPolicyGuids[$row.Kind]
                    }
                    else { $missing.Add("Missing $($m.Rights) on $($row.Object)") }
                }
            }
            # Absent software has no auditable object. At least one installed target
            # is required. An unreadable object or an unmapped branch prevents Ready.
            $status = if ($present -gt 0) {
                if ($missing.Count -or $m.Limitation) { 'Partial' } else { 'Ready' }
            } elseif ($unreadable) { 'Unknown' }
            elseif ($policyOff) { 'PolicyDisabled' }
            elseif ($missing.Count) { 'Missing' }
            elseif ($excluded.Count) { 'ProtectedScope' }
            else { 'Absent' }
            $why = (@($m.Limitation; $missing | Select-Object -Unique -First 3) -ne '') -join ' '
            if ($excluded.Count) {
                $why = "$why Excluded Defender keys without verified SetValue auditing: $($excluded -join ', ').".Trim()
            }
            if ($status -eq 'Absent') { $why = "No installed target. $why".Trim() }
        }
        [pscustomobject]@{
            Id = $rule.id; Title = $rule.title; SourceStatus = $m.SourceStatus; SaclStatus = $status; SaclReason = $why
            Verified = $present; Absent = $absent; Unverified = $missing.Count; ProtectedScope = $excluded.Count
            Rights = $m.Rights; Targets = $m.Targets; PolicyGuid = $policyGuid
        }
    }
}

function Get-WelaSaclReport {
    param($Rules, [switch]$UseCached)
    $objects = @()
    $policies = @{}
    $map = @()
    $problem = ''
    try {
        $map = @(Get-WelaConfigText $script:SaclRulesPath | ConvertFrom-Csv)
        if ($UseCached -or -not (TestWindows)) { throw 'Cached or non-Windows audit. Live SACLs are unknown.' }
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell to audit both registry views.' }
        $config = Read-WelaSaclCatalog
        $privileges = Enable-WelaPrivilege -Privileges 'SeSecurityPrivilege'
        if (-not $privileges.SeSecurityPrivilege) { throw 'SeSecurityPrivilege is unavailable.' }
        $policies = Get-WelaSaclPolicies
        $objects = @(Get-WelaSaclObservations $config $policies)
    } catch { $problem = $_.Exception.Message }
    try {
        $results = @(Get-WelaSaclRuleResults $Rules $objects $policies $map -Unavailable $problem)
    } catch {
        $problem = $_.Exception.Message
        $results = @(Get-WelaSaclRuleResults -Rules $Rules -Unavailable $problem)
    }
    return [pscustomobject]@{ Objects = $objects; Rules = $results; Problem = $problem }
}

function Get-WelaSaclRules {
    param($Rules)
    foreach ($rule in $Rules) {
        if ($rule.channel -contains 'sec' -and $rule.event_ids -match '^(465[6-9]|466[03]|4670)$') { $rule }
    }
}

function Test-WelaSaclRuleUsable {
    param($Result, [bool]$PolicyEnabled)
    if (-not $Result -or $Result.SourceStatus -in 'deprecated','unsupported') { return $false }
    switch ($Result.SaclStatus) {
        'PolicyOnly' { return $PolicyEnabled }
        'Ready' { return $true }
        'Alternative' { return $true }
        # A limited mapping remains Partial in the report. Count the reviewed
        # scope only when every installed target was verified.
        'Partial' { return ($Result.Verified -gt 0 -and $Result.Unverified -eq 0) }
        default { return $false }
    }
}

function Write-WelaSaclSummary {
    param($Report)
    if ($Report.Problem) { Write-Host "[WARN] $($Report.Problem)" -ForegroundColor DarkYellow }
    $counts = @($Report.Rules | Group-Object SaclStatus | ForEach-Object { "$($_.Name)=$($_.Count)" })
    Write-Host "Object access rules: $($counts -join ', ')"
    Write-Host 'Ready verifies success policy and SACLs on installed target roots. Validate actual events separately.'
}

function Invoke-WelaSaclAuditing {
    param([string]$OutType)
    $rules = Get-WelaConfigText $script:SecurityRulesPath | ConvertFrom-Json -ErrorAction Stop
    $report = Get-WelaSaclReport @(Get-WelaSaclRules $rules)
    if ($OutType -eq 'csv' -and -not $report.Problem) {
        $targetCsv = Join-Path $script:ScriptRoot 'WELA-Sacl-Targets.csv'
        $ruleCsv = Join-Path $script:ScriptRoot 'WELA-Sacl-Rules.csv'
        $report.Objects | Export-Csv -LiteralPath $targetCsv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        $report.Rules | Export-Csv -LiteralPath $ruleCsv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        Write-Host "SACL reports saved to $targetCsv and $ruleCsv"
    } else {
        foreach ($row in $report.Objects) {
            Write-Host "[$($row.Sacl)] $($row.Object) | $($row.Rights) | $($row.Kind) policy $($row.Policy) | $($row.Group) $($row.Detail)"
        }
    }
    Write-WelaSaclSummary $report
    if ($report.Problem -or @($report.Objects | Where-Object { $_.Sacl -eq 'Unknown' -or $_.Policy -eq 'Unknown' }).Count) { return 1 }
    return 0
}

function AuditLogSetting {
    param (
        [string] $outType,
        [string] $Baseline,
        [switch] $debug
    )

    if (-not $debug -and -not (TestAdministrator)) {
        throw "'audit-settings' needs Administrator privileges to read the audit policy."
    }
    if (-not (CollectAuditpol -UseCached:$debug)) {
        throw "Could not read the audit policy from $script:AuditpolTxtPath."
    }

    $enabledguid = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($guid in (GetAuditpol).GetEnumerator()) {
        if ($guid.Value -ne "No Auditing") {
            [void]$enabledguid.Add($guid.Key)
        }
    }
    # Let callers detect a failed audit before they consume reports from a prior run.
    try {
        $all_rules = Get-WelaConfigText $script:SecurityRulesPath | ConvertFrom-Json -ErrorAction Stop
        if (-not $all_rules) { throw 'No detection rules found.' }
    } catch {
        throw "Cannot load security_rules.json. $($_.Exception.Message)"
    }
    $all_rules | ForEach-Object {
        $_ | Add-Member -MemberType NoteProperty -Name "applicable" -Value $false
        $_ | Add-Member -MemberType NoteProperty -Name "ideal" -Value $false
    }
    $auditResult = BuildAuditResult -all_rules $all_rules -Baseline $Baseline -enabledguid $enabledguid

    # ベースラインが扱っていないサブカテゴリでも、そのサブカテゴリが有効ならルールは動く。
    # ルール自身が持つ subcategory_guids を見て救済する。
    $all_rules | ForEach-Object {
        if (-not $_.applicable) {
            foreach ($guid in $_.subcategory_guids) {
                if ($enabledguid -contains $guid) {
                    $_.applicable = $true
                    break
                }
            }
        }
    }

    # Apply this after the general any-subcategory fallback. File System success
    # alone must never enable a rule that needs registry access, or vice versa.
    $saclRules = @(Get-WelaSaclRules $all_rules)
    $byId = @{}
    if ($saclRules.Count) {
        $report = Get-WelaSaclReport $saclRules -UseCached:$debug
        foreach ($item in $report.Rules) { $byId[$item.Id] = $item }
        foreach ($rule in $saclRules) {
            $item = $byId[$rule.id]
            $rule.applicable = Test-WelaSaclRuleUsable $item $rule.applicable
            $rule | Add-Member -NotePropertyName SourceStatus -NotePropertyValue $item.SourceStatus
            $rule | Add-Member -NotePropertyName SaclStatus -NotePropertyValue $item.SaclStatus
            $rule | Add-Member -NotePropertyName SaclReason -NotePropertyValue $item.SaclReason
        }
        Write-WelaSaclSummary $report
    }

    $domainNtlm = Get-WelaDomainNtlmState
    $auditResult += [WELA]::new(
        "NTLM Authentication", "Domain NTLM auditing", $domainNtlm.Description, @(),
        "Not configured", "Enable all (7) on domain controllers only", "",
        "AuditNTLMInDomain; applicability is determined from Win32_OperatingSystem.ProductType."
    )
    $auditResult | ForEach-Object { $_.CountByLevel() }

    $auditResult | ForEach-Object {
        $_ | Add-Member -MemberType NoteProperty -Name RuleCount -Value 0
        $_.RuleCount = ($_.Rules | Measure-Object).Count
        # Security 4656/4663 are shared by several subcategories. Only the
        # verified policy can supply this rule, even when another one is on.
        $policyGuid = $_.PolicyGuid
        $usable = @($_.Rules | Where-Object {
            $_.applicable -and (-not $byId.ContainsKey($_.id) -or
                ($byId[$_.id].PolicyGuid -and $byId[$_.id].PolicyGuid -eq $policyGuid) -or
                ($byId[$_.id].SaclStatus -eq 'PolicyOnly' -and $enabledguid -contains $policyGuid))
        }).Count
        $_ | Add-Member -NotePropertyName UsableRuleCount -NotePropertyValue $usable
        $_ | Add-Member -MemberType NoteProperty -Name RuleCountByLevel -Value ""
        $ruleCounts = ""
        foreach ($level in [WELA]::Levels) {
            $count = $_.RulesCount[$level]
            if (-not $count) {
                $count = 0
            }
            if ($level -eq "informational") {
                $ruleCounts += "info:$([string]$count)"
            } else {
                $ruleCounts += "$($level):$($count), "
            }
        }
        $_.RuleCountByLevel = $ruleCounts
    }

    if ($outType -eq "std") {
        $auditResult | Group-Object -Property Category | ForEach-Object {
            # Count a rule only once in a category, even when a shared event
            # ID lists it against multiple policy GUIDs.
            $categoryRules = @($_.Group | Select-Object -ExpandProperty Rules | Sort-Object id -Unique)
            $enabledCount = @($categoryRules | Where-Object { $_.applicable }).Count
            $disabledCount = $categoryRules.Count - $enabledCount
            $out = ""
            $color = ""
            if (@($_.Group | Where-Object { $_.Rules.Count -gt 0 }).Count -eq 0) {
                # Configuration-only rows have no rule coverage to aggregate.
                # Preserve their observed state, including applicability and errors.
                $out = ($_.Group | Select-Object -ExpandProperty CurrentSetting -Unique) -join '; '
                if (-not $out) { $out = 'Unknown' }
                $color = 'DarkYellow'
            }
            elseif (@($_.Group | Where-Object { $_.CurrentSetting -ne "Unknown" }).Count -eq 0) {
                # 設定を確認できないカテゴリ。無効と断定はできない
                $out = "Unknown"
                $color = "DarkYellow"
            }
            elseif ($disabledCount -eq 0 -and $enabledCount -ne 0){
                $out = "Enabled"
                $color = "Green"
            }
            elseif ($disabledCount -ne 0 -and $enabledCount -eq 0)
            {
                $out = "Disabled"
                $color = "Red"
            }
            else
            {
                $out = "Partially Enabled"
                $color = "DarkYellow"
            }
            $enabledPercentage = "0.00%"
            if ($enabledCount + $disabledCount -ne 0) {
                $enabledPercentage = "({0:N2}%)" -f (($enabledCount / ($enabledCount + $disabledCount)) * 100)
            }
            if ($_.Name -notmatch "Powershell" -and $_.Name -notmatch "Security Advanced") {
                $enabledPercentage = ""
            }
            Write-Host "$( $_.Name ): $out$($enabledPercentage)" -ForegroundColor $color
            $_.Group | ForEach-Object {
                $_.Output($outType)
            }
            Write-Host ""
        }
    } elseif ($outType -eq "table") {
        $auditResult | Select-Object -Property Category, SubCategory, RuleCount, UsableRuleCount, DefaultSetting, CurrentSetting, RecommendedSetting, Volume | Format-Table
    }

    # 1つのルールが複数カテゴリに属するため、集計とCSVはルールID単位で重複排除する
    $uniqueRules = $auditResult | Select-Object -ExpandProperty Rules | Sort-Object -Property id -Unique
    $usableRules   = @($uniqueRules | Where-Object { $_.applicable -eq $true })
    $unUsableRules = @($uniqueRules | Where-Object { $_.applicable -eq $false })

    $auditCsv    = Join-Path $script:ScriptRoot "WELA-Audit-Result.csv"
    $usableCsv   = Join-Path $script:ScriptRoot "UsableRules.csv"
    $unusableCsv = Join-Path $script:ScriptRoot "UnusableRules.csv"
    $currentJson = Join-Path $script:ScriptRoot "mitre-ttp-navigator-current.json"
    $idealJson   = Join-Path $script:ScriptRoot "mitre-ttp-navigator-ideal.json"

    $auditResult | Select-Object -Property Category, SubCategory, RuleCount, UsableRuleCount, RuleCountByLevel, DefaultSetting, CurrentSetting, RecommendedSetting, Volume, Note | Export-Csv -LiteralPath $auditCsv -NoTypeInformation -ErrorAction Stop
    $usableRules   | Select-Object title, level, service, category, description, id, SourceStatus, SaclStatus, SaclReason | Export-Csv -LiteralPath $usableCsv -NoTypeInformation -ErrorAction Stop
    $unUsableRules | Select-Object title, level, service, category, description, id, SourceStatus, SaclStatus, SaclReason | Export-Csv -LiteralPath $unusableCsv -NoTypeInformation -ErrorAction Stop

    if ($outType -eq "gui") {
        $usableRules   | Select-Object title, level, service, category, description, id, SourceStatus, SaclStatus, SaclReason | Out-GridView -Title "Usable Detection Rules"
        $unUsableRules | Select-Object title, level, service, category, description, id, SourceStatus, SaclStatus, SaclReason | Out-GridView -Title "Unusable Detection Rules"
        $auditResult | Select-Object -Property Category, SubCategory, RuleCount, UsableRuleCount, RuleCountByLevel, DefaultSetting, CurrentSetting, RecommendedSetting, Volume, Note | Out-GridView -Title "WELA Audit Result"
    }

    Write-Output "Audit check result saved to: $auditCsv"
    Write-Output "Usable detection rules list saved to: $usableCsv"
    Write-Output "Unusable detection rules list saved to: $unusableCsv"

    Export-MitreHeatmap -sigmaRules $uniqueRules -OutputPath $currentJson
    Write-Output "MITRE ATT&CK Navigator data(based on current settings) saved to: $currentJson"
    Export-MitreHeatmap -sigmaRules $uniqueRules -OutputPath $idealJson -UseIdealCount $true
    Write-Output "MITRE ATT&CK Navigator data(based on ideal settings) saved to: $idealJson"

    $totalRulesCount  = @($uniqueRules).Count
    $usableRulesCount = $usableRules.Count
    Write-Host ""
    if ($totalRulesCount -eq 0) {
        Write-Host "No detection rules were loaded, so utilization cannot be calculated." -ForegroundColor Red
    } else {
        # 数値のまま閾値判定する。書式化した文字列で比較すると辞書順比較になる
        $utilization = ($usableRulesCount / $totalRulesCount) * 100
        $color = if ($utilization -ge 70) { "Green" } elseif ($utilization -ge 10) { "DarkYellow" } else { "Red" }
        Write-Host ("You can utilize {0:N2}% of your detection rules." -f $utilization) -ForegroundColor $color
    }
    Write-Host ""
}


# BEGIN ATTACK-REMAP (auto-generated by tools/update_attack_remap.py - do not edit by hand)
# Source: MITRE ATT&CK Enterprise v20.1 (revoked-by relationships, chains collapsed)
$script:AttackVersion = "20"
$script:AttackTechniqueRemap = @{
    "T1002"     = "T1560"
    "T1004"     = "T1547.004"
    "T1009"     = "T1027.001"
    "T1013"     = "T1547.010"
    "T1015"     = "T1546.008"
    "T1017"     = "T1072"
    "T1019"     = "T1542.001"
    "T1022"     = "T1560"
    "T1023"     = "T1547.009"
    "T1024"     = "T1573"
    "T1028"     = "T1021.006"
    "T1031"     = "T1543.003"
    "T1032"     = "T1573"
    "T1035"     = "T1569.002"
    "T1038"     = "T1574.001"
    "T1042"     = "T1546.001"
    "T1044"     = "T1574.010"
    "T1045"     = "T1027.002"
    "T1050"     = "T1543.003"
    "T1053.001" = "T1053.002"
    "T1054"     = "T1685"
    "T1058"     = "T1574.011"
    "T1060"     = "T1547.001"
    "T1063"     = "T1518.001"
    "T1065"     = "T1571"
    "T1066"     = "T1027.005"
    "T1067"     = "T1542.003"
    "T1070.001" = "T1685.005"
    "T1070.002" = "T1685.006"
    "T1073"     = "T1574.001"
    "T1075"     = "T1550.002"
    "T1076"     = "T1021.001"
    "T1077"     = "T1021.002"
    "T1079"     = "T1573"
    "T1081"     = "T1552.001"
    "T1084"     = "T1546.003"
    "T1085"     = "T1218.011"
    "T1086"     = "T1059.001"
    "T1088"     = "T1548.002"
    "T1089"     = "T1685"
    "T1093"     = "T1055.012"
    "T1094"     = "T1095"
    "T1096"     = "T1564.004"
    "T1097"     = "T1550.003"
    "T1099"     = "T1070.006"
    "T1100"     = "T1505.003"
    "T1101"     = "T1547.005"
    "T1103"     = "T1546.010"
    "T1107"     = "T1070.004"
    "T1109"     = "T1542.002"
    "T1116"     = "T1553.002"
    "T1117"     = "T1218.010"
    "T1118"     = "T1218.004"
    "T1121"     = "T1218.009"
    "T1122"     = "T1546.015"
    "T1126"     = "T1070.005"
    "T1128"     = "T1546.007"
    "T1130"     = "T1553.004"
    "T1131"     = "T1547.002"
    "T1138"     = "T1546.011"
    "T1139"     = "T1552.003"
    "T1141"     = "T1056.002"
    "T1142"     = "T1555.001"
    "T1143"     = "T1564.003"
    "T1144"     = "T1553.001"
    "T1145"     = "T1552.004"
    "T1146"     = "T1070.003"
    "T1147"     = "T1564.002"
    "T1148"     = "T1690"
    "T1150"     = "T1647"
    "T1151"     = "T1036.006"
    "T1152"     = "T1569.001"
    "T1154"     = "T1546.005"
    "T1155"     = "T1059.002"
    "T1156"     = "T1546.004"
    "T1157"     = "T1574.004"
    "T1158"     = "T1564.001"
    "T1159"     = "T1543.001"
    "T1160"     = "T1543.004"
    "T1161"     = "T1546.006"
    "T1162"     = "T1647"
    "T1163"     = "T1037.004"
    "T1164"     = "T1547.007"
    "T1165"     = "T1037.005"
    "T1166"     = "T1548.001"
    "T1167"     = "T1555.002"
    "T1168"     = "T1053"
    "T1169"     = "T1548.003"
    "T1170"     = "T1218.005"
    "T1171"     = "T1557.001"
    "T1172"     = "T1090.004"
    "T1173"     = "T1559.002"
    "T1174"     = "T1556.002"
    "T1177"     = "T1547.008"
    "T1178"     = "T1134.005"
    "T1179"     = "T1056.004"
    "T1180"     = "T1546.002"
    "T1181"     = "T1055.011"
    "T1182"     = "T1546.009"
    "T1183"     = "T1546.012"
    "T1184"     = "T1563.001"
    "T1186"     = "T1055.013"
    "T1188"     = "T1090.003"
    "T1191"     = "T1218.003"
    "T1192"     = "T1566.002"
    "T1193"     = "T1566.001"
    "T1194"     = "T1566.003"
    "T1196"     = "T1218.002"
    "T1198"     = "T1553.003"
    "T1206"     = "T1548.003"
    "T1208"     = "T1558.003"
    "T1209"     = "T1547.003"
    "T1214"     = "T1552.002"
    "T1215"     = "T1547.006"
    "T1223"     = "T1218.001"
    "T1483"     = "T1568.002"
    "T1487"     = "T1561.002"
    "T1488"     = "T1561.001"
    "T1492"     = "T1565.001"
    "T1493"     = "T1565.002"
    "T1494"     = "T1565.003"
    "T1500"     = "T1027.004"
    "T1501"     = "T1543.002"
    "T1502"     = "T1134.004"
    "T1503"     = "T1555.003"
    "T1504"     = "T1546.013"
    "T1506"     = "T1550.004"
    "T1514"     = "T1548.004"
    "T1519"     = "T1546.014"
    "T1522"     = "T1552.005"
    "T1527"     = "T1550.001"
    "T1536"     = "T1578.004"
    "T1547.011" = "T1647"
    "T1562"     = "T1685"
    "T1562.001" = "T1685"
    "T1562.002" = "T1685.001"
    "T1562.003" = "T1690"
    "T1562.004" = "T1686"
    "T1562.006" = "T1685"
    "T1562.007" = "T1686.001"
    "T1562.008" = "T1685.002"
    "T1562.009" = "T1688"
    "T1562.010" = "T1689"
    "T1562.011" = "T1685.003"
    "T1562.012" = "T1685.004"
    "T1562.013" = "T1686.002"
    "T1574.002" = "T1574.001"
    "T1656"     = "T1684.001"
    "T1672"     = "T1684.002"
}
# END ATTACK-REMAP

function Export-MitreHeatmap {
    param (
        [Parameter(Mandatory = $true)]
        [array]$sigmaRules,

        [Parameter(Mandatory = $false)]
        [string]$OutputPath = "mitre-ttp-heatmap.json",

        [Parameter(Mandatory=$false)]
        [bool]$UseIdealCount = $false
    )
    # ATT&CK Navigator のレイヤに載るのはテクニックIDのみ。
    # tactic(TA....)や cve./car./attack.g.... といったタグは対象外。
    # さらに ATT&CK が revoked にしたIDは置換先に書き換える。Navigator は revoked の
    # エントリを黙って捨てるため、書き換えないとカバレッジが欠落する。
    $tagMapping = @{}
    foreach ($rule in $sigmaRules) {
        if (-not $rule.tags) {
            continue
        }
        # Two tags on one rule can collapse onto the same technique (T1562 and T1562.001
        # both become T1685), so de-duplicate per rule before counting.
        $techniqueIds = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($tag in $rule.tags) {
            if ($tag -cnotmatch '^T\d{4}(\.\d{3})?$') {
                continue
            }
            $techniqueId = $tag
            if ($script:AttackTechniqueRemap.ContainsKey($tag)) {
                $techniqueId = $script:AttackTechniqueRemap[$tag]
            }
            [void]$techniqueIds.Add($techniqueId)
        }
        foreach ($techniqueId in $techniqueIds) {
            if (-not $tagMapping.ContainsKey($techniqueId)) {
                $tagMapping[$techniqueId] = @{
                    titles = @()
                    idealCount = 0
                    applicableCount = 0
                }
            }
            $tagMapping[$techniqueId].titles += $rule.title
            if ($rule.applicable -eq $true) {
                $tagMapping[$techniqueId].applicableCount++
            }
            if ($rule.ideal -eq $true) {
                $tagMapping[$techniqueId].idealCount++
            }
        }
    }

    $techniques = @()
    $tagMapping.Keys | ForEach-Object {
        $techniqueId = $_
        $info = $tagMapping[$techniqueId]
        $titlesCount = $info.titles.Count
        $matched = if ($UseIdealCount) { $info.idealCount } else { $info.applicableCount }
        $score = if ($titlesCount -gt 0) {
            [int][math]::Round(($matched / $titlesCount) * 100, 2)
        } else {
            0
        }

        $techniques += @{
            techniqueID = $techniqueId
            score = $score
            comment = ($info.titles -join ", ")
            showSubtechniques = $true
        }
    }

    $colors = @(
        "#c62828",  # Red
        "#fff176",  # Yellow
        "#ffa726",  # Orange
        "#c8e6c9",  # Light Green
        "#2e7d32"   # Dark Green
    )

    $heatmap = @{
        "name" = "WELA detection heatmap"
        "versions" = @{
            "attack" = $script:AttackVersion
            "navigator" = "5.3.2"
            "layer" = "4.5"
        }
        "domain" = "enterprise-attack"
        "description" = "WELA detection heatmap"
        "techniques" = $techniques
        "gradient" = @{
            "colors" = $colors
            "minValue" = 0
            "maxValue" = 100
        }
        "legendItems" = @()
        "metadata" = @()
        "links" = @()
        "showTacticRowBackground" = $false
        "tacticRowBackground" = "#dddddd"
        "selectTechniquesAcrossTactics" = $true
        "selectSubtechniquesWithParent" = $false
        "selectVisibleTechniques" = $false
    }

    # PowerShell 5.1 の Out-File 既定は UTF-16LE で、ATT&CK Navigator が読めないため UTF-8 で書く
    $heatmap | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding utf8 -ErrorAction Stop
}



function AuditFileSize {
    # 推奨サイズはベースラインによらず共通のため、パラメータは取らない
    if (-not (TestWindows)) {
        Write-Host "[ERROR] 'audit-filesize' reads Windows event logs and can only run on Windows." -ForegroundColor Red
        return
    }

    # 対象のイベントログ名をハッシュテーブル化
    $logNames = @{
        "Application" = @("20 MB", "128 MB+")
        "Microsoft-Windows-AppLocker/EXE and DLL" = @("1 MB", "256 MB+")
        "Microsoft-Windows-AppLocker/MSI and Script" = @("1 MB", "256 MB+")
        "Microsoft-Windows-AppLocker/Packaged app-Deployment" = @("1 MB", "256 MB+")
        "Microsoft-Windows-AppLocker/Packaged app-Execution" = @("1 MB", "256 MB+")
        "Microsoft-Windows-Bits-Client/Analytic" = @("1 MB", "128 MB+")
        "Microsoft-Windows-Bits-Client/Operational" = @("1 MB", "128 MB+")
        "Microsoft-Windows-CodeIntegrity/Operational" = @("1 MB", "128 MB+")
        "Microsoft-Windows-Crypto-DPAPI/Debug" = @("1 MB", "128 MB+")
        "Microsoft-Windows-DFSN-Server/Admin" = @("1 MB", "128 MB+")
        "Microsoft-Windows-DriverFrameworks-UserMode/Operational" = @("1 MB", "128 MB+")
        "Microsoft-Windows-NTLM/Operational" = @("1 MB", "128 MB+")
        "Microsoft-Windows-PowerShell/Operational" = @("15 MB", "256 MB+")
        "Microsoft-Windows-PrintService/Admin" = @("1 MB", "128 MB+")
        "Microsoft-Windows-PrintService/Operational" = @("1 MB", "128 MB+")
        "Microsoft-Windows-Security-Mitigations/KernelMode" = @("1 MB", "128 MB+")
        "Microsoft-Windows-Security-Mitigations/UserMode" = @("1 MB", "128 MB+")
        "Microsoft-Windows-SmbClient/Security" = @("8 MB", "128 MB+")
        "Microsoft-Windows-TaskScheduler/Operational" = @("1 MB", "128 MB+")
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" = @("1 MB", "128 MB+")
        "Microsoft-Windows-Windows Defender/Operational" = @("16MB", "128 MB+")
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall" = @("1 MB", "256 MB+")
        "Microsoft-Windows-WMI-Activity/Operational" = @("1 MB", "128 MB+")
        "Security" = @("20 MB", "256 MB+")
        "System" = @("20 MB", "128 MB+")
        "Windows PowerShell" = @("15 MB", "256 MB+")
    }

    $results = @()

    $missingLogs = @()

    foreach ($logName in $logNames.Keys | Sort-Object) {
        # 存在しないログ(役割やOSエディションによる)で全体を止めない
        $logInfo = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if (-not $logInfo) {
            $missingLogs += $logName
            continue
        }
        $maxLogSize = [math]::Floor($logInfo.MaximumSizeInBytes / 1MB)
        $recommendedSize = [int]($logNames[$logName][1] -replace " MB\+?", "")
        # ローテーション直前までファイルは上限まで育つので、95%以上を「ほぼ満杯」とみなす
        $logIsFull = $logInfo.MaximumSizeInBytes -gt 0 -and
                     $logInfo.FileSize -ge ($logInfo.MaximumSizeInBytes * 0.95)
        $logMode = if ($logInfo.LogMode -eq "Retain") { "NoOverwrite" } else { $logInfo.LogMode }
        $correctSetting = if ($maxLogSize -ge $recommendedSize -and $logMode -ne "NoOverwrite") { "Y" } else { "N" }

        $results += [PSCustomObject]@{
            LogFile         = Split-Path $logInfo.LogFilePath -Leaf
            CurrentLogSize  = "{0:N2} MB" -f ($logInfo.FileSize / 1MB)
            MaxLogSize      = "$maxLogSize MB"
            Default         = $logNames[$logName][0]
            Recommended     = $logNames[$logName][1]
            IsLogFull       = $logIsFull
            LogMode         = $logMode
            CorrectSetting  = $correctSetting
        }
    }

    # Format-Tableには色つき出力の機能はないので、Write-Hostで色をつける
    $tableLayout = "{0,-75} {1,-15} {2,-10} {3,-10} {4,-15} {5,-10} {6,-15} {7,-10}"
    Write-Host ($tableLayout -f `
        "Log File", `
        "Current Size", `
        "Max Size", `
        "Default", `
        "Recommended", `
        "Is Full", `
        "Log Mode", `
        "Correct Setting" `
        )
    Write-Host ($tableLayout -f `
        "--------", `
        "------------", `
        "--------", `
        "------", `
        "-----------", `
        "-------", `
        "--------", `
        "--------------" `
        )
    foreach ($result in $results) {
        $color = if ($result.CorrectSetting -eq "Y") { "Green" } else { "Red" }
        Write-Host ($tableLayout -f `
        $result.LogFile, `
        $result.CurrentLogSize, `
        $result.MaxLogSize, `
        $result.Default, `
        $result.Recommended, `
        $result.IsLogFull, `
        $result.LogMode, `
        $result.CorrectSetting `
        ) -ForegroundColor $color
    }

    if ($missingLogs.Count -gt 0) {
        Write-Host ""
        Write-Host "Skipped $($missingLogs.Count) log(s) that do not exist on this machine:" -ForegroundColor DarkYellow
        $missingLogs | ForEach-Object { Write-Host "  - $_" -ForegroundColor DarkYellow }
    }

    $fileSizeCsv = Join-Path $script:ScriptRoot "WELA-FileSize-Result.csv"
    $results | Export-Csv -LiteralPath $fileSizeCsv -NoTypeInformation -ErrorAction Stop
    Write-Host ""
    Write-Host "Audit file size result saved to: $fileSizeCsv"
}


function UpdateRules {
    $ErrorActionPreference = 'Stop'
    $baseUrl = "https://raw.githubusercontent.com/Yamato-Security/WELA/main/config"
    $downloads = @(
        @{ Url = "$baseUrl/eid_subcategory_mapping.csv"; Path = $script:EidMappingPath },
        @{ Url = "$baseUrl/security_rules.json";         Path = $script:SecurityRulesPath },
        @{ Url = "$baseUrl/audit_sacl_targets.json";     Path = $script:SaclTargetsPath },
        @{ Url = "$baseUrl/audit_sacl_rules.csv";        Path = $script:SaclRulesPath }
    )

    # A single-file release has no config folder until the first update.
    $configDir = Split-Path -Parent $script:SecurityRulesPath
    [void][IO.Directory]::CreateDirectory($configDir)
    $updateId = [guid]::NewGuid().ToString('N')
    try {
        # Download the complete set before changing any active file. Never mix a
        # fresh rules file with old mappings because the last download failed.
        foreach ($item in $downloads) {
            if ([IO.Directory]::Exists($item.Path)) { throw "Expected a file at $($item.Path), found a directory." }
            $item.TempPath = "$($item.Path).$updateId.download"
            Write-Host "Downloading $($item.Url)"
            try {
                Invoke-WebRequest -Uri $item.Url -OutFile $item.TempPath -UseBasicParsing -ErrorAction Stop
                $file = Get-Item -LiteralPath $item.TempPath -ErrorAction Stop
                if ($file.Length -eq 0) { throw 'The downloaded file is empty.' }
            } catch {
                throw "Failed to download $($item.Url). No configuration files were changed. $_"
            }
        }

        foreach ($item in $downloads) {
            # File operations treat brackets literally and throw on failure.
            # Replace existing files in place without deleting them first.
            if ([IO.File]::Exists($item.Path)) {
                [IO.File]::Replace($item.TempPath, $item.Path, [NullString]::Value)
            } else {
                [IO.File]::Move($item.TempPath, $item.Path)
            }
            Write-Host "Saved to $($item.Path)" -ForegroundColor Green
        }
    } finally {
        foreach ($item in $downloads) {
            if ($item.ContainsKey('TempPath') -and [IO.File]::Exists($item.TempPath)) {
                Remove-Item -LiteralPath $item.TempPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
    if ($script:WelaEmbeddedConfig.Count) {
        Write-Host "Updated files in $configDir take precedence over the copies built into WELA.ps1."
    }
}

function Get-WelaDomainNtlmState {
    # ProductType distinguishes an actual DC from a member server with AD DS tools installed.
    $state = [pscustomobject]@{
        Applicable = $false
        Readable = $false
        Value = $null
        Description = 'Unknown (computer role could not be determined)'
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType -ErrorAction Stop
        switch ($os.ProductType) {
            1 { $state.Description = 'Not applicable (Windows client)'; return $state }
            2 { $state.Applicable = $true }
            3 { $state.Description = 'Not applicable (member or standalone server, including non-DC AD CS)'; return $state }
            default { return $state }
        }
    } catch {
        $state.Description = "Unknown (computer role query failed: $($_.Exception.Message))"
        return $state
    }
    try {
        $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
        $state.Description = 'Not configured'
        if (Test-Path -LiteralPath $path -ErrorAction Stop) {
            $properties = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
            $property = $properties.PSObject.Properties['AuditNTLMInDomain']
            if ($null -ne $property) {
                $state.Value = $property.Value
                $state.Description = switch ($state.Value) {
                    0 { 'Disabled (0)' }
                    7 { 'Enable all (7)' }
                    default { "Value $($state.Value) (not interpreted as Enable all)" }
                }
            }
        }
        $state.Readable = $true
    } catch {
        $state.Description = "Unknown (domain NTLM registry read failed: $($_.Exception.Message))"
    }
    return $state
}

function Confirm-WelaOutgoingNtlmAudit {
    # This decision is about one observed state. The writer must check the
    # same state again immediately before applying the operator's decision.
    param([string]$Current, [switch]$Auto)
    switch -CaseSensitive ($Current) {
        'Absent'  { $description = 'Not configured (Allow all)' }
        'DWord:0' { $description = 'Allow all (0)' }
        'DWord:1' {
            Write-Host '[SKIPPED] Outgoing NTLM traffic is already Audit all (1).' -ForegroundColor Yellow
            return $false
        }
        'DWord:2' {
            Write-Host '[WARN] Outgoing NTLM traffic is set to Deny all (2). This may be intentional or the result of an earlier WELA release.' -ForegroundColor DarkYellow
            if ($Auto) {
                Write-Host "[SKIPPED] Deny all was kept. If it was not set on purpose, change it to Audit all (1): Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -Name RestrictSendingNTLMTraffic -Value 1 -Type DWord" -ForegroundColor Yellow
                return $false
            }
            if ((Read-Host 'Change Deny all to Audit all (1), allowing outgoing NTLM authentication? (y/N)') -eq 'y') { return $true }
            Write-Host '[SKIPPED] Deny all was kept.' -ForegroundColor Yellow
            return $false
        }
        default {
            Write-Host '[SKIPPED] Outgoing NTLM traffic has an unrecognized value or type and was left unchanged.' -ForegroundColor Yellow
            return $false
        }
    }
    Write-Host "Outgoing NTLM traffic: $description"
    return ($Auto -or (Read-Host "Change outgoing NTLM traffic from '$description' to 'Audit all (1)'? (Y/n)") -in '','y')
}

function Set-WelaDomainNtlmAudit {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param ([switch]$Auto)
    $state = Get-WelaDomainNtlmState
    Write-Host "Domain NTLM auditing: $($state.Description)"
    if (-not $state.Applicable) {
        Write-Host '[SKIPPED] Domain NTLM policy is only changed on a confirmed domain controller.' -ForegroundColor Yellow
        return
    }
    if (-not $state.Readable) {
        throw 'Domain NTLM policy was not changed because its current state could not be read.'
    }
    if ($state.Value -is [int] -and $state.Value -eq 7) {
        Write-Host '[SKIPPED] Domain NTLM auditing is already Enable all (7).' -ForegroundColor Yellow
        return
    }
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    if (-not $PSCmdlet.ShouldProcess("$path\AuditNTLMInDomain", 'Set domain NTLM auditing to Enable all (7)')) { return }
    if (-not $Auto) {
        $response = Read-Host "Change domain NTLM auditing from '$($state.Description)' to 'Enable all (7)'? (Y/n)"
        if ($response -ne '' -and $response -ne 'Y') {
            Write-Host '[SKIPPED] Domain NTLM auditing.' -ForegroundColor Yellow
            return
        }
    }
    try {
        if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) {
            New-Item -Path $path -ErrorAction Stop | Out-Null
        }
        Set-ItemProperty -LiteralPath $path -Name AuditNTLMInDomain -Value 7 -Type DWord -ErrorAction Stop
        $after = Get-WelaDomainNtlmState
        if (-not $after.Applicable -or -not $after.Readable -or $after.Value -ne 7) {
            throw "Read-back did not confirm Enable all (7). Observed: $($after.Description)"
        }
        Write-Host '[OK] Domain NTLM auditing: Enable all (7), registry value verified.' -ForegroundColor Green
        Write-Host 'Group Policy or MDM may reapply a different value; validate events on the domain controller.'
    } catch {
        throw "Domain NTLM configuration failed: $($_.Exception.Message)"
    }
}


# Keep the list of writable settings in the script. A backup supplies values,
# never a path, service name, executable or argument list for an elevated write.
$WelaConfigBackupPattern = '\AWELA-CONFIG-[0-9]{8}-[0-9]{6}-[a-f0-9]{12}\z'
$WelaConfigControls = @('EventLogs','Registry','AuditPolicy','ADCS')

function Get-WelaBaselineLogTargets {
    $largeLogs = @(
        "Security",
        "Microsoft-Windows-PowerShell/Operational",
        "Windows PowerShell"
    )
    $mediumLogs = @(
        "System",
        "Application",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Bits-Client/Operational",
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
        "Microsoft-Windows-NTLM/Operational",
        "Microsoft-Windows-Security-Mitigations/KernelMode",
        "Microsoft-Windows-Security-Mitigations/UserMode",
        "Microsoft-Windows-PrintService/Admin",
        "Microsoft-Windows-PrintService/Operational",
        "Microsoft-Windows-SmbClient/Security",
        "Microsoft-Windows-AppLocker/MSI and Script",
        "Microsoft-Windows-AppLocker/EXE and DLL",
        "Microsoft-Windows-AppLocker/Packaged app-Deployment",
        "Microsoft-Windows-AppLocker/Packaged app-Execution",
        "Microsoft-Windows-CodeIntegrity/Operational",
        "Microsoft-Windows-Crypto-DPAPI/Debug",
        "Microsoft-Windows-Diagnosis-Scripted/Operational",
        "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
        "Microsoft-Windows-WMI-Activity/Operational",
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        "Microsoft-Windows-TaskScheduler/Operational"
    )
    foreach ($name in $largeLogs + $mediumLogs) {
        $size = if ($largeLogs -contains $name) { 1GB } else { 128MB }
        [pscustomobject]@{ Group='EventLogs'; Kind='Size'; Key="Size|$name"; Name=$name; Label="$name maximum size"; Desired="$size" }
    }
    # Resize before enabling. Restore in reverse order so a previously
    # disabled debug channel is disabled again before its limit is restored.
    foreach ($name in 'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-DriverFrameworks-UserMode/Operational','Microsoft-Windows-Crypto-DPAPI/Debug') {
        [pscustomobject]@{ Group='EventLogs'; Kind='Enabled'; Key="Enabled|$name"; Name=$name; Label="$name enabled"; Desired='True' }
    }
}

function Get-WelaBaselineAuditTargets {
    $auditPolicies = @(
        @{Category = "Account Logon"; Name = "Credential Validation"; GUID = "0CCE923F-69AE-11D9-BED3-505054503030"},
        @{Category = "Account Logon"; Name = "Kerberos Authentication Service"; GUID = "0CCE9242-69AE-11D9-BED3-505054503030"},
        @{Category = "Account Logon"; Name = "Kerberos Service Ticket Operations"; GUID = "0CCE9240-69AE-11D9-BED3-505054503030"},
        @{Category = "Account Management"; Name = "Computer Account Management"; GUID = "0CCE9236-69AE-11D9-BED3-505054503030"},
        @{Category = "Account Management"; Name = "Distribution Group Management"; GUID = "0CCE9238-69AE-11D9-BED3-505054503030"},
        @{Category = "Account Management"; Name = "Other Account Management Events"; GUID = "0CCE923A-69AE-11D9-BED3-505054503030"},
        @{Category = "Account Management"; Name = "Security Group Management"; GUID = "0CCE9237-69AE-11D9-BED3-505054503030"},
        @{Category = "Account Management"; Name = "User Account Management"; GUID = "0CCE9235-69AE-11D9-BED3-505054503030"},
        @{Category = "Detailed Tracking"; Name = "Plug and Play"; GUID = "0cce9248-69ae-11d9-bed3-505054503030"},
        @{Category = "Detailed Tracking"; Name = "Process Creation"; GUID = "0CCE922B-69AE-11D9-BED3-505054503030"},
        @{Category = "Detailed Tracking"; Name = "Process Termination"; GUID = "0CCE922C-69AE-11D9-BED3-505054503030"},
        @{Category = "Detailed Tracking"; Name = "RPC Events"; GUID = "0CCE922E-69AE-11D9-BED3-505054503030"},
        @{Category = "DS Access"; Name = "Directory Service Access"; GUID = "0CCE923B-69AE-11D9-BED3-505054503030"},
        @{Category = "DS Access"; Name = "Directory Service Changes"; GUID = "0CCE923C-69AE-11D9-BED3-505054503030"},
        @{Category = "Logon/Logoff"; Name = "Account Lockout"; GUID = "0CCE9217-69AE-11D9-BED3-505054503030"},
        @{Category = "Logon/Logoff"; Name = "Logoff"; GUID = "0CCE9216-69AE-11D9-BED3-505054503030"},
        @{Category = "Logon/Logoff"; Name = "Logon"; GUID = "0CCE9215-69AE-11D9-BED3-505054503030"},
        @{Category = "Logon/Logoff"; Name = "Other Logon/Logoff Events"; GUID = "0CCE921C-69AE-11D9-BED3-505054503030"},
        @{Category = "Logon/Logoff"; Name = "Special Logon"; GUID = "0CCE921B-69AE-11D9-BED3-505054503030"},
        @{Category = "Object Access"; Name = "Certification Services"; GUID = "0CCE9221-69AE-11D9-BED3-505054503030"},
        @{Category = "Object Access"; Name = "File Share"; GUID = "0CCE9224-69AE-11D9-BED3-505054503030"},
        @{Category = "Object Access"; Name = "Detailed File Share"; GUID = "0CCE9244-69AE-11D9-BED3-505054503030"},
        @{Category = "Object Access"; Name = "Filtering Platform Connection"; GUID = "0CCE9226-69AE-11D9-BED3-505054503030"},
        @{Category = "Object Access"; Name = "Other Object Access Events"; GUID = "0CCE9227-69AE-11D9-BED3-505054503030"},
        @{Category = "Object Access"; Name = "Removable Storage"; GUID = "0CCE9245-69AE-11D9-BED3-505054503030"},
        @{Category = "Object Access"; Name = "SAM"; GUID = "0CCE9220-69AE-11D9-BED3-505054503030"},
        @{Category = "Policy Change"; Name = "Audit Policy Change"; GUID = "0CCE922F-69AE-11D9-BED3-505054503030"},
        @{Category = "Policy Change"; Name = "Authentication Policy Change"; GUID = "0CCE9230-69AE-11D9-BED3-505054503030"},
        @{Category = "Policy Change"; Name = "Other Policy Change Events"; GUID = "0CCE9234-69AE-11D9-BED3-505054503030"},
        @{Category = "Privilege Use"; Name = "Sensitive Privilege Use"; GUID = "0CCE9228-69AE-11D9-BED3-505054503030"},
        @{Category = "System"; Name = "Security State Change"; GUID = "0CCE9210-69AE-11D9-BED3-505054503030"},
        @{Category = "System"; Name = "Security System Extension"; GUID = "0CCE9211-69AE-11D9-BED3-505054503030"},
        @{Category = "System"; Name = "System Integrity"; GUID = "0CCE9212-69AE-11D9-BED3-505054503030"},
        @{Category = "System"; Name = "Other System Events"; GUID = "0CCE9214-69AE-11D9-BED3-505054503030"}
    )
    foreach ($policy in $auditPolicies) {
        [pscustomobject]@{ Group='AuditPolicy'; Kind='Policy'; Key="Policy|$($policy.GUID)"; Name=$policy.GUID
            Label="$($policy.Category) - $($policy.Name)"; Desired='3' }
    }
}

function New-WelaBaselineRegistryTarget {
    param($Path, $Name, $Desired, $Group = 'Registry')
    [pscustomobject]@{ Group=$Group; Kind='Value'; Key="Value|$Path|$Name"; Path=$Path; Name=$Name
        Label="HKLM\$Path\$Name"; Desired=$Desired }
}

function Get-WelaBaselineCA {
    # The active local CA is authoritative, including on hosts without the
    # ServerManager PowerShell module. Never use an old CA name from a backup.
    $path = 'SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
    if (-not $key) { return }
    try { $name = $key.GetValue('Active', $null, 'DoNotExpandEnvironmentNames') }
    finally { $key.Dispose() }
    if ($null -eq $name) { return }
    if ($name -isnot [string] -or $name -match '[\\/\x00-\x1f]' -or $name -in '','.','..') { throw 'Invalid active CA name.' }
    # A removed CA can leave registry entries behind. Do not include stale
    # keys in the plan or discover a missing service after unrelated writes.
    try { $null = Get-Service -Name CertSvc -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName,*') { return }
        throw
    }
    $ca = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$path\$name")
    if (-not $ca) { throw 'The active CA configuration is unavailable.' }
    $ca.Dispose()
    return "$path\$name"
}

function Add-WelaBaselineOmission {
    param($Omissions, [string]$Reason, [switch]$Unsupported)
    # Restore has no omissions record. It must verify its complete selection
    # before writing anything, even if a role has since disappeared.
    if ($null -eq $Omissions) { throw $Reason }
    if ($Unsupported) { $Omissions.Unsupported++ } else { $Omissions.Failed++ }
    Write-Host "[SKIPPED] $Reason" -ForegroundColor Yellow
}

function Get-WelaBaselineTargets {
    param([string[]]$Control, $Omissions, [string[]]$RestoreKeys)
    if ($Control -contains 'EventLogs') { Get-WelaBaselineLogTargets }
    if ($Control -contains 'Registry') {
        # HKLM\SOFTWARE\Policies is shared by the 32- and 64-bit registry
        # views. A second write via Wow6432Node would conflict with our first.
        $root = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell'
        New-WelaBaselineRegistryTarget "$root\ModuleLogging" EnableModuleLogging 'DWord:1'
        New-WelaBaselineRegistryTarget "$root\ScriptBlockLogging" EnableScriptBlockLogging 'DWord:1'
        New-WelaBaselineRegistryTarget "$root\ModuleLogging\ModuleNames" '*' 'String:*'
        New-WelaBaselineRegistryTarget 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 'DWord:1'
        $ntlm = 'SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
        # 1 audits outgoing traffic. 2 is a restriction for outgoing NTLM
        # but enables auditing for all accounts on the incoming setting.
        New-WelaBaselineRegistryTarget $ntlm RestrictSendingNTLMTraffic 'DWord:1'
        New-WelaBaselineRegistryTarget $ntlm AuditReceivingNTLMTraffic 'DWord:2'

        # A role-specific setting that could not be read at backup time
        # must not prevent restoring other registry settings from that backup.
        $domainTarget = New-WelaBaselineRegistryTarget 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' AuditNTLMInDomain 'DWord:7'
        if (-not $RestoreKeys -or $RestoreKeys -ccontains $domainTarget.Key) {
            $domain = Get-WelaDomainNtlmState
            Write-Host "Domain NTLM auditing: $($domain.Description)"
            if ($domain.Applicable) {
                if ($domain.Readable) { $domainTarget }
                else { Add-WelaBaselineOmission $Omissions 'Cannot read the domain NTLM policy.' }
            }
        }
        $ldapTarget = New-WelaBaselineRegistryTarget 'SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' '15 Field Engineering' 'DWord:5'
        if (-not $RestoreKeys -or $RestoreKeys -ccontains $ldapTarget.Key) {
            try {
                if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction Stop) { $ldapTarget }
            } catch { Add-WelaBaselineOmission $Omissions "Cannot check the NTDS role. $_" }
        }
    }
    if ($Control -contains 'AuditPolicy') { Get-WelaBaselineAuditTargets }
    if ($Control -contains 'ADCS') {
        try {
            $ca = Get-WelaBaselineCA
            if ($ca) { New-WelaBaselineRegistryTarget $ca AuditFilter 'DWord:127' ADCS }
            else { Write-Host '[N/A] No active local certification authority.' }
        } catch { Add-WelaBaselineOmission $Omissions "Cannot check the active CA. $_" }
    }
}

function Read-WelaBaselineRegistry {
    param($Target)
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Target.Path)
    if (-not $key) { return 'Absent' }
    try {
        if ($key.GetValueNames() -notcontains $Target.Name) { return 'Absent' }
        $kind = $key.GetValueKind($Target.Name).ToString()
        # The baseline sets DWORDs and one literal '*' string. Refuse to
        # overwrite data we cannot round-trip, and never expand %variables%.
        if ($kind -notin 'DWord','String','ExpandString','QWord') {
            throw [NotSupportedException]::new("Unsupported $kind value at $($Target.Label).")
        }
        $value = $key.GetValue($Target.Name, $null, 'DoNotExpandEnvironmentNames')
        if ($null -eq $value) { throw "Registry value disappeared at $($Target.Label)." }
        return "$($kind):$value"
    } finally { $key.Dispose() }
}

function Get-WelaBaselineValue {
    param($Target)
    switch ($Target.Kind) {
        'Value' { return Read-WelaBaselineRegistry $Target }
        'Policy' { return [string](Get-WelaIisAuditPolicyMask $Target.Name) }
        { $_ -in 'Size','Enabled' } {
            try { $log = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new($Target.Name) }
            catch {
                if ($_.Exception.GetBaseException() -is [Diagnostics.Eventing.Reader.EventLogNotFoundException]) { return }
                throw
            }
            try {
                if ($Target.Kind -eq 'Size') { return [string]$log.MaximumSizeInBytes }
                return [string]$log.IsEnabled
            } finally { $log.Dispose() }
        }
        default { throw 'Unknown baseline target.' }
    }
}

function Assert-WelaBaselineValue {
    param($Target, $Value)
    if ($Value -isnot [string]) { throw "Missing or invalid state for $($Target.Label)." }
    switch ($Target.Kind) {
        'Value' {
            if ($Value -ceq 'Absent' -or $Value -cmatch '\A(?:String|ExpandString):[^\x00]*\z') { return }
            if ($Value -cmatch '\ADWord:(-?\d+)\z') { $null = [int]$Matches[1]; return }
            if ($Value -cmatch '\AQWord:(-?\d+)\z') { $null = [long]$Matches[1]; return }
        }
        'Policy' { if ($Value -cmatch '\A[0-3]\z') { return } }
        'Size' {
            # Windows can report limits such as 102400000 bytes that do not
            # align with EVTX chunks. Preserve the exact positive Int64 limit.
            $bytes = 0L
            if ($Value -cmatch '\A[1-9][0-9]*\z' -and [long]::TryParse($Value, [ref]$bytes)) { return }
        }
        'Enabled' { if ($Value -cin 'True','False') { return } }
    }
    throw "Invalid $($Target.Kind) setting for $($Target.Label)."
}

function Format-WelaBaselineValue {
    param($Target, $Value)
    switch ($Target.Kind) {
        'Size'   { return "$([long]$Value / 1MB) MiB" }
        'Policy' { return @('No auditing','Success','Failure','Success and Failure')[[int]$Value] }
        default  { return ($Value -replace '[\x00-\x1f\x7f]', '?') }
    }
}

function Invoke-WelaBaselineTool {
    param([ValidateSet('wevtutil.exe','auditpol.exe')]$Name, [string[]]$Arguments)
    $command = Get-Command -Name "$env:SystemRoot\System32\$Name" -CommandType Application -ErrorAction Stop
    # On 5.1 redirected native errors can otherwise hide the exit code.
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    # PowerShell writes the native exit status to the global scope. A
    # same-named local variable would hide the actual result.
    $global:LASTEXITCODE = $null
    $output = & $command @Arguments 2>&1
    $code = $global:LASTEXITCODE
    if ($code -ne 0) { throw "$Name failed (exit $code). $(@($output) -join ' ')" }
}

function Set-WelaBaselineRegistry {
    param($Target, $Value)
    if ($Target.Group -eq 'ADCS') {
        if ((Get-WelaBaselineCA) -cne $Target.Path) { throw 'The active CA changed. Review the configuration.' }
        $status = (Get-Service -Name CertSvc -ErrorAction Stop).Status
        if ($status -notin 'Running','Stopped') { throw "Certificate Services is $status. Retry after the service stabilizes." }
    }
    if ($Target.Name -eq 'AuditNTLMInDomain') {
        if ($Value -ceq 'DWord:7') { Set-WelaDomainNtlmAudit -Auto; return }
        $domain = Get-WelaDomainNtlmState
        if (-not $domain.Applicable -or -not $domain.Readable) { throw 'Cannot confirm domain controller role and NTLM policy.' }
    }
    if ($Target.Name -eq '15 Field Engineering' -and -not (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction Stop)) {
        throw 'NTDS is no longer present.'
    }
    Write-WelaBaselineRegistryValue $Target $Value
    if ($Target.Group -eq 'ADCS' -and $status -eq 'Running') {
        Restart-Service -Name CertSvc -ErrorAction Stop
        if ((Get-Service -Name CertSvc -ErrorAction Stop).Status -ne 'Running') { throw 'Certificate Services did not restart.' }
    }
}

function Write-WelaBaselineRegistryValue {
    param($Target, $Value)
    # RegistryKey operations treat the ModuleNames value named '*' literally.
    # Never delete a key: an administrator may have added other values since.
    $base = [Microsoft.Win32.Registry]::LocalMachine
    if ($Value -ceq 'Absent') {
        $key = $base.OpenSubKey($Target.Path, $true)
        if (-not $key) { throw "Registry key disappeared at $($Target.Label)." }
        try { $key.DeleteValue($Target.Name, $true) } finally { $key.Dispose() }
    } else {
        $kind, $data = $Value -split ':', 2
        if ($kind -eq 'DWord') { $data = [int]$data }
        if ($kind -eq 'QWord') { $data = [long]$data }
        $key = $base.CreateSubKey($Target.Path)
        try { $key.SetValue($Target.Name, $data, [Microsoft.Win32.RegistryValueKind]$kind) }
        finally { $key.Dispose() }
    }
}

function Set-WelaBaselineValue {
    param($Target, $Value)
    Assert-WelaBaselineValue $Target $Value
    switch ($Target.Kind) {
        'Value' { Set-WelaBaselineRegistry $Target $Value }
        'Size' { Invoke-WelaBaselineTool wevtutil.exe @('sl', $Target.Name, "/ms:$Value") }
        'Enabled' { Invoke-WelaBaselineTool wevtutil.exe @('sl', $Target.Name, "/e:$($Value.ToLowerInvariant())") }
        'Policy' {
            $success = if ([int]$Value -band 1) { '/success:enable' } else { '/success:disable' }
            $failure = if ([int]$Value -band 2) { '/failure:enable' } else { '/failure:disable' }
            Invoke-WelaBaselineTool auditpol.exe @('/set', "/subcategory:{$($Target.Name)}", $success, $failure)
        }
        default { throw 'Unknown baseline target.' }
    }
}

function Show-WelaBaselineChange {
    param($Change)
    $t = $Change.Target
    $from = Format-WelaBaselineValue $t $Change.Before
    $to = Format-WelaBaselineValue $t $Change.After
    Write-Host "  $($t.Label) : $from -> $to"
    if ($t.Name -eq 'RestrictSendingNTLMTraffic' -and $Change.After -ceq 'DWord:2') {
        Write-Host '[WARN] Deny all outgoing NTLM traffic. This can prevent authentication to remote servers.' -ForegroundColor Yellow
    }
    if ($t.Group -eq 'ADCS') {
        Write-Host '[WARN] Changing AuditFilter restarts Certificate Services if it is running.' -ForegroundColor Yellow
    }
    if ($t.Kind -eq 'Size' -and [long]$Change.After -lt [long]$Change.Before) {
        Write-Host '[WARN] A smaller log can reduce retention. Export any events you need first.' -ForegroundColor Yellow
    }
}

function Get-WelaBaselinePlan {
    param([string[]]$Control, [switch]$Snapshot, [switch]$Auto, $Omissions)
    foreach ($target in (Get-WelaBaselineTargets $Control -Omissions $Omissions)) {
        try {
            $before = Get-WelaBaselineValue $target
            if ($null -eq $before -and $target.Group -eq 'EventLogs') {
                Write-Host "[N/A] $($target.Name) is not installed."
                continue
            }
            Assert-WelaBaselineValue $target $before
        } catch [NotSupportedException] {
            Add-WelaBaselineOmission $Omissions $_.Exception.Message -Unsupported
            continue
        } catch {
            Add-WelaBaselineOmission $Omissions "Cannot capture $($target.Label). $_"
            continue
        }
        $change = [pscustomobject]@{ Target=$target; Before=$before; After=$target.Desired }
        if ($Snapshot) { $change.After = $null; $change; continue }
        if ($target.Name -eq 'RestrictSendingNTLMTraffic') {
            if (Confirm-WelaOutgoingNtlmAudit -Current $before -Auto:$Auto) { $change }
            continue
        }
        if ($before -ceq $target.Desired -or ($target.Kind -eq 'Size' -and [long]$before -ge [long]$target.Desired)) {
            Write-Host "[SKIPPED] $($target.Label) is already configured."
            continue
        }
        Show-WelaBaselineChange $change
        if ($Auto -or (Read-Host 'Include this change? (Y/n)') -in '','y') { $change }
    }
}

function Save-WelaBaselinePlan {
    param($Plan, [ValidateSet('Snapshot','Configure','Restore')]$Kind, [int]$Omitted)
    $id = 'WELA-CONFIG-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture) + '-' + [guid]::NewGuid().ToString('N').Substring(0,12)
    $items = @(foreach ($change in $Plan) {
        [pscustomobject]@{ Group=$change.Target.Group; Key=$change.Target.Key; Before=$change.Before; After=$change.After }
    })
    $data = [pscustomobject]@{ Id=$id; Kind=$Kind; Items=$items; Omitted=$Omitted }
    Write-WelaProtectedBackupFile $id before $data -Baseline
    Write-Host "[OK] Verified backup: $id ($Kind, $($items.Count) settings)" -ForegroundColor Green
    Write-Host "Restore with: .\WELA.ps1 configure -Action Restore -Backup $id"
    return $id
}

function Get-WelaBaselineRestorePlan {
    param($Id, [string[]]$Control, [switch]$Auto)
    $saved = Read-WelaProtectedBackupFile $Id before -Baseline
    if ($saved.Id -cne $Id -or $saved.Kind -cnotin 'Configure','Restore','Snapshot' -or -not $saved.Items.Count) {
        throw 'Invalid configure backup.'
    }
    $receipt = $null
    if ($saved.Kind -eq 'Snapshot') {
        Write-Host '[WARN] This is a manual snapshot. Restoring it replaces later changes to the selected settings.' -ForegroundColor Yellow
    } else {
        $receipt = Read-WelaProtectedBackupFile $Id after -Baseline
        if (-not $receipt) {
            if ($Auto) { throw 'Interrupted configuration requires interactive review. Retry without -Auto.' }
            Write-Host '[WARN] Interrupted run. Check which changes were applied before restoring.' -ForegroundColor Yellow
        } elseif ($receipt.Id -cne $Id -or $null -eq $receipt.Started) {
            throw 'Invalid configure backup receipt.'
        }
    }
    $rows = @($saved.Items | Where-Object { $Control -contains $_.Group })
    if (-not $rows.Count) { throw 'This backup contains no settings for the selected controls.' }
    # Do not query roles that a failed run never reached. They might have
    # been removed or become unreadable since the interrupted configuration.
    if ($receipt) {
        $rows = @($rows | Where-Object { $receipt.Started -ccontains $_.Key })
        if (-not $rows.Count) { return }
    }
    $catalog = @{}
    foreach ($target in (Get-WelaBaselineTargets $rows.Group -RestoreKeys $rows.Key)) { $catalog[$target.Key] = $target }
    $seen = @{}
    $plan = @()
    foreach ($row in $rows) {
        if ($row.Key -isnot [string] -or $seen.ContainsKey($row.Key)) { throw 'Invalid or duplicate backup setting.' }
        $seen[$row.Key] = $true
        $target = $catalog[$row.Key]
        if (-not $target -or $target.Group -cne $row.Group -or $target.Key -cne $row.Key) {
            throw "Cannot match $($row.Key) to the current computer. Check installed roles or select unaffected groups with -Control."
        }
        Assert-WelaBaselineValue $target $row.Before
        if ($saved.Kind -ne 'Snapshot') {
            Assert-WelaBaselineValue $target $row.After
        }
        $current = Get-WelaBaselineValue $target
        Assert-WelaBaselineValue $target $current
        if ($current -ceq $row.Before) { continue }
        # Compare against the original verified write, even when a newer
        # release recommends a different value for this setting.
        if ($saved.Kind -ne 'Snapshot' -and $current -cne $row.After) {
            throw "A later change conflicts with $($target.Label). Check Group Policy or use -Control to restore other groups."
        }
        $plan += [pscustomobject]@{ Target=$target; Before=$current; After=$row.Before }
    }
    # Reverse the write order (including an undo of a previous restore).
    [array]::Reverse($plan)
    return $plan
}

function Assert-WelaBaselinePlan {
    param($Plan, [ValidateSet('Before','After')]$Stage)
    foreach ($change in $Plan) {
        if ((Get-WelaBaselineValue $change.Target) -cne $change.$Stage) {
            throw "Unexpected $Stage state for $($change.Target.Label). Check concurrent changes or Group Policy."
        }
    }
}

function Invoke-WelaBaselineChanges {
    param($Plan, [ValidateSet('Configure','Restore')]$Kind, [int]$Omitted)
    # Preflight all accepted changes, including after the confirmation prompt.
    # An automatic backup covers only this plan. The receipt narrows it to
    # attempted writes if the run fails partway through.
    Assert-WelaBaselinePlan $Plan Before
    $id = Save-WelaBaselinePlan $Plan $Kind -Omitted $Omitted
    $started = [Collections.Generic.List[string]]::new()
    try {
        foreach ($change in $Plan) {
            Assert-WelaBaselinePlan @($change) Before
            $started.Add($change.Target.Key)
            Set-WelaBaselineValue $change.Target $change.After
            Assert-WelaBaselinePlan @($change) After
            Write-Host "[OK] Verified $($change.Target.Label)" -ForegroundColor Green
        }
        Assert-WelaBaselinePlan $Plan After
    } catch {
        $failure = $_.Exception.Message
        throw "$Kind failed at $($change.Target.Label). $failure Some settings may have changed. Backup: $id."
    } finally {
        try {
            Write-WelaProtectedBackupFile $id after ([pscustomobject]@{ Id=$id; Started=$started.ToArray() }) -Baseline
        } catch {
            throw "Could not finish the receipt for $id. $failure $_ The verified original is retained. Review it interactively."
        }
    }
    if ($Omitted) { Write-Host "[WARN] Verified $($Plan.Count) setting(s). Skipped $Omitted." -ForegroundColor Yellow }
    else { Write-Host "[OK] $Kind completed. Verified $($Plan.Count) setting(s)." -ForegroundColor Green }
}

function ConfigureAuditSettings {
    param([string]$Action = 'Configure', [string]$Backup, [string[]]$Control = $script:WelaConfigControls, [switch]$Auto)
    $ErrorActionPreference = 'Stop'
    if ($Action -eq 'ListBackups') {
        $directory = Get-WelaBackupDirectory -Baseline -AllowMissing
        $ids = @(if ($directory) {
            Get-ChildItem -LiteralPath $directory -File -Filter '*.before' -ErrorAction Stop |
                Where-Object { $_.BaseName -cmatch $script:WelaConfigBackupPattern } |
                Sort-Object BaseName -Descending | ForEach-Object { $_.BaseName }
        })
        if (-not $ids.Count) { Write-Host 'No configure backups found on this computer.' }
        foreach ($id in $ids) {
            try {
                $saved = Read-WelaProtectedBackupFile $id before -Baseline
                $status = $saved.Kind
                if ($status -ne 'Snapshot' -and -not (Read-WelaProtectedBackupFile $id after -Baseline)) { $status += ', interrupted' }
                if ($saved.Omitted) { $status += ", $($saved.Omitted) skipped" }
                Write-Host "$id ($status, $($saved.Items.Count) settings)"
            } catch { Write-Host "[WARN] $id (unreadable) $_" -ForegroundColor Yellow }
        }
        return
    }
    if ($Action -eq 'Restore') {
        $plan = @(Get-WelaBaselineRestorePlan $Backup $Control -Auto:$Auto)
        if (-not $plan.Count) { Write-Host 'The selected settings already match. Nothing to restore.'; return }
        Write-Host "Restore settings from $Backup on this computer:"
        foreach ($change in $plan) { Show-WelaBaselineChange $change }
        if (-not $Auto -and (Read-Host 'Restore these settings? (y/N)') -ne 'y') {
            Write-Host 'Restore cancelled. Nothing was changed.'
            return
        }
        Invoke-WelaBaselineChanges $plan Restore
        return
    }
    $omissions = @{ Unsupported=0; Failed=0 }
    $snapshot = $Action -eq 'Backup'
    $plan = @(Get-WelaBaselinePlan $Control -Snapshot:$snapshot -Auto:$Auto -Omissions $omissions)
    $omitted = $omissions.Unsupported + $omissions.Failed
    if ($omitted) {
        Write-Host "[WARN] Excluded from backup and changes: $($omissions.Unsupported) unsupported, $($omissions.Failed) unreadable." -ForegroundColor Yellow
    }
    if ($snapshot) {
        if ($plan.Count) { $null = Save-WelaBaselinePlan $plan Snapshot -Omitted $omitted }
        else { Write-Host 'No applicable settings to back up.' }
    } elseif ($plan.Count) {
        Invoke-WelaBaselineChanges $plan Configure -Omitted $omitted
    } else { Write-Host 'No changes selected or needed.' }
    if ($omissions.Failed) {
        throw "$Action incomplete. Could not read $($omissions.Failed) setting(s). Review the skipped items."
    }
}

$logo = @"
┏┓┏┓┏┳━━━┳┓  ┏━━━┓
┃┃┃┃┃┃┏━━┫┃  ┃┏━┓┃
┃┃┃┃┃┃┗━━┫┃  ┃┃ ┃┃
┃┗┛┗┛┃┏━━┫┃ ┏┫┗━┛┃
┗┓┏┓┏┫┗━━┫┗━┛┃┏━┓┃
 ┗┛┗┛┗━━━┻━━━┻┛ ┗┛
  by Yamato Security
"@

function Read-WelaSaclCatalog {
    Get-WelaConfigText $script:SaclTargetsPath | ConvertFrom-Json -ErrorAction Stop
}

# Use the same target definitions for configuration and verification. The optional
# sections are additive and existing-only. Older versions ignore these sections.
function Get-WelaSaclDefinitions {
    param($Config, [switch]$IncludeNoisy, [switch]$Inspect)
    foreach ($group in @('default', 'noisy', 'check')) {
        $source = $Config
        if ($group -eq 'check') {
            if (-not $Inspect -or -not $Config.audit_only) { continue }
            $source = $Config.audit_only
        }
        if ($group -eq 'noisy') {
            if (-not $IncludeNoisy -or -not $Config.noisy) { continue }
            $source = $Config.noisy
        }
        foreach ($section in 'registry', 'registry_existing', 'files', 'user_files', 'user_registry', 'user_registry_existing') {
            $user = $section.StartsWith('user_')
            $registry = $section.Contains('registry')
            foreach ($item in $source.$section) {
                if (-not $item) { throw "Empty SACL target in $section." }
                $provision = $section -in 'registry','user_registry'
                if ($provision -and $group -ne 'default') { throw 'Optional targets must be existing-only.' }
                $relative = if (-not $user) { $item.path } elseif ($registry) { $item.key } else { $item.relpath }
                if (-not $relative -or $relative -match '(^|\\)\.\.?(\\|$)' -or
                    ($user -and $relative -match '^\\|:') -or
                    ($registry -and -not $user -and $relative -notmatch '^HKLM:\\(SOFTWARE|SYSTEM|SAM|SECURITY)(\\|$)')) {
                    throw "Invalid $section target '$relative'."
                }
                # Old scripts use these two entries from update-rules. They have
                # no support for existing-only targets or scoped inheritance.
                if ($item.legacy_only) {
                    if ($section -ne 'registry' -or $relative -notin $script:WelaServicesRoot,$script:WelaWinSockParameters) {
                        throw "Unexpected legacy target '$relative'."
                    }
                    continue
                }
                $service = $registry -and -not $user -and $relative -match '^HKLM:\\SYSTEM\\CurrentControlSet\\Services(\\|$)'
                $leaf = ''
                if ($service) {
                    if ($provision) { throw "Service targets must be existing-only. Refresh audit_sacl_targets.json with update-rules." }
                    if ($relative -match '^HKLM:\\SYSTEM\\CurrentControlSet\\Services\\\*\\(Parameters|NetworkProvider|Instances|Parameters\\Instances)$') {
                        $leaf = $Matches[1]
                    } elseif ($relative.Contains('*')) { throw "Invalid service template '$relative'." }
                }
                $key = if (-not $user) { $relative } elseif ($registry) { "HKCU:\$relative" } else { "%USERPROFILE%\$relative" }
                if ($group -ne 'default') { $key = $group + ':' + $key }
                $mask = if ($registry) { [int][System.Security.AccessControl.RegistryRights]($item.rights -join ',') }
                        else { [int][System.Security.AccessControl.FileSystemRights]($item.rights -join ',') }
                $flags = 0xC0 # Success and failure
                if ($item.inherit) { $flags = $flags -bor $(if ($registry) { 2 } else { 3 }) }
                if ($item.propagation) {
                    if ($item.propagation -ne 'NoPropagateInherit' -or -not $item.inherit) { throw "Invalid propagation for $key." }
                    $flags = $flags -bor 4
                }
                [pscustomobject]@{
                    Key = $key; Group = $group; User = $user; Path = $relative; Provision = $provision
                    Kind = $(if ($registry) { 'Registry' } else { 'FileSystem' })
                    Service = $service; ServiceLeaf = $leaf
                    Mask = $mask; Flags = $flags; Rights = $item.rights -join ','; Note = $item.note
                }
            }
        }
    }
}

function Get-WelaSaclErrorState {
    param($Exception)
    while ($Exception) {
        if ($Exception -is [IO.FileNotFoundException] -or $Exception -is [IO.DirectoryNotFoundException] -or
            ($Exception -is [ComponentModel.Win32Exception] -and $Exception.NativeErrorCode -in 2,3)) { return 'Absent' }
        $Exception = $Exception.InnerException
    }
    return 'Unknown'
}

function Test-WelaLocalSaclPath {
    # Never follow a profile junction, symbolic link, or redirected network folder
    # while applying elevated audit changes. File APIs are literal, including brackets.
    param([string]$Path)
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':') -or $Path -match '(^|\\)\.\.?(\\|$)') { throw "Not a local path: $Path" }
    $root = [IO.Path]::GetPathRoot($Path)
    if ([IO.DriveInfo]::new($root).DriveType -eq [IO.DriveType]::Network) { throw "Network drive: $root" }
    $part = $root
    foreach ($name in $Path.Substring($root.Length).Split('\')) {
        if (-not $name -or $name -in '.','..') { throw "Invalid path component: $Path" }
        $part = [IO.Path]::Combine($part, $name)
        $attr = [IO.File]::GetAttributes($part)
        if ($attr -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point skipped: $part" }
    }
    return [bool]($attr -band [IO.FileAttributes]::Directory)
}

function Get-WelaSaclObjects {
    param($Definitions, $userProfile, [string]$UserRoot)
    $serviceNames = $null
    $enumerationError = ''
    foreach ($def in $Definitions) {
        if ($def.User -ne [bool]$userProfile) { continue }
        $state = ''
        $detail = ''
        $names = @()
        if ($def.Kind -eq 'Registry') {
            if (-not [Environment]::Is64BitOperatingSystem -and $def.Path -match '\\Wow6432Node\\') { continue }
            if ($userProfile) {
                $names = @("USERS\$UserRoot\$($def.Path)")
                if (-not $UserRoot) {
                    $state = 'Offline'
                    $detail = 'The user hive is not loaded. Read-only auditing never mounts it.'
                    $names = @("USERS\$($userProfile.Sid)\$($def.Path)")
                }
            } else { $names = @($def.Path -replace '^HKLM:\\','MACHINE\') }
            # Inspection and configuration share the same expansion. Classes\*
            # and other non-service registry keys are always literal.
            if ($def.ServiceLeaf) {
                if ($null -eq $serviceNames -and -not $enumerationError) {
                    try {
                        $serviceNames = @(Get-WelaServiceNames)
                        if (-not $serviceNames.Count) { throw 'No service names returned by the registry.' }
                    } catch { $enumerationError = $_.Exception.Message }
                }
                if ($enumerationError) { $state = 'Unknown'; $detail = $enumerationError }
                else { $names = @($serviceNames | ForEach-Object { "MACHINE\SYSTEM\CurrentControlSet\Services\$_\$($def.ServiceLeaf)" }) }
            }
        } else {
            $path = if ($userProfile) { "$($userProfile.Path)\$($def.Path)" } else { [Environment]::ExpandEnvironmentVariables($def.Path) }
            if ($path -match '%ProgramFiles\(x86\)%' -and -not [Environment]::Is64BitOperatingSystem) { continue }
            $names = @($path)
            # Only expand the single Firefox profile-directory component, never a
            # wildcard supplied by a profile name or a recursive file pattern.
            if ($userProfile -and $def.Path -match '^(AppData\\Roaming\\Mozilla\\Firefox\\Profiles)\\\*\\([^\\*?]+)$') {
                $parent = "$($userProfile.Path)\$($Matches[1])"
                $leaf = $Matches[2]
                try {
                    if (-not (Test-WelaLocalSaclPath $parent)) { throw 'Expected a directory.' }
                    $dirs = @([IO.Directory]::GetDirectories($parent))
                    if ($dirs.Count) { $names = @($dirs | ForEach-Object { "$_\$leaf" }) }
                    else { $state = 'Absent' }
                } catch { $state = Get-WelaSaclErrorState $_.Exception; $detail = $_.Exception.Message }
            }
        }
        foreach ($name in $names) {
            $display = $name
            $status = $state
            $reason = $detail
            if ($def.Kind -eq 'Registry') {
                $display = $name -replace '^MACHINE\\','HKLM:\' -replace '^USERS\\','HKU\'
                if ($userProfile) { $display = "HKU\$($userProfile.Sid)\$($def.Path)" }
            } elseif (-not $status) {
                try {
                    $directory = Test-WelaLocalSaclPath $name
                    if ($directory -ne [bool]($def.Flags -band 3)) { throw 'Unexpected file/directory type.' }
                } catch { $status = Get-WelaSaclErrorState $_.Exception; $reason = $_.Exception.Message }
            }
            [pscustomobject]@{
                Key = $def.Key; Group = $def.Group; Display = $display; Kind = $def.Kind
                NativeName = $name; NativeType = $(if ($def.Kind -eq 'Registry') { 4 } else { 1 })
                Mask = $def.Mask; Flags = $def.Flags; Rights = $def.Rights; Note = $def.Note
                Provision = $def.Provision; Status = $status; Detail = $reason
                ProfileSid = $userProfile.Sid; ProfilePath = $userProfile.Path
            }
        }
    }
}

function Set-WelaSaclFiles {
    param($Objects, $Journal)
    foreach ($target in $Objects) {
        $label = $target.Display
        if ($target.Status) {
            if ($target.Status -eq 'Absent') { Write-Host "[SKIPPED] $label : not present on this host" -ForegroundColor DarkYellow }
            else { Write-Host "[SKIPPED] $label : $($target.Detail)" -ForegroundColor DarkYellow }
            continue
        }
        $change = Get-WelaIisSaclChange $target
        if ($change.Before -ceq $change.After) {
            Write-Host "[SKIPPED] $label : SACL already present" -ForegroundColor Yellow
            continue
        }
        Set-WelaBackedUpSacl $Journal $target $change
        Write-Host "[OK] $label  ($($target.Note))" -ForegroundColor Green
    }
}

function Enable-WelaPrivilege {
    # Enable SeSecurityPrivilege (required to read/write SACLs) + backup/restore (for reg load/unload).
    # Returns @{ PrivName = $true/$false } - AdjustTokenPrivileges returns true even when a privilege is
    # NOT held (it sets ERROR_NOT_ALL_ASSIGNED=1300), so the last Win32 error is validated per privilege.
    param([string[]] $Privileges = @("SeSecurityPrivilege","SeBackupPrivilege","SeRestorePrivilege"))
    if (-not ("WELA.PrivHelper" -as [type])) {
        Add-Type -Namespace WELA -Name PrivHelper -MemberDefinition @"
[DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr h, uint acc, out IntPtr tok);
[DllImport("advapi32.dll", SetLastError=true)] public static extern bool LookupPrivilegeValue(string host, string name, out long luid);
[DllImport("advapi32.dll", SetLastError=true)] public static extern bool AdjustTokenPrivileges(IntPtr tok, bool dis, ref TOKEN_PRIVILEGES np, uint len, IntPtr prev, IntPtr rl);
[DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
[DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
// Layout must match native TOKEN_PRIVILEGES exactly: DWORD Count; LUID(LowPart DWORD, HighPart LONG); DWORD Attr.
// (A single 8-byte 'long' Luid would be 8-byte aligned on x64 and insert padding, misaligning the struct.)
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
public struct TOKEN_PRIVILEGES { public uint Count; public uint LuidLow; public int LuidHigh; public uint Attr; }
public static bool Enable(string priv) {
    IntPtr tok; if(!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return false;
    try {
        long luid; if(!LookupPrivilegeValue(null, priv, out luid)) return false;
        TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
        tp.Count=1; tp.LuidLow=(uint)(luid & 0xFFFFFFFF); tp.LuidHigh=(int)(luid >> 32); tp.Attr=0x2;
        bool ok = AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        return ok && System.Runtime.InteropServices.Marshal.GetLastWin32Error() == 0;
    } finally { CloseHandle(tok); }
}
"@
    }
    $res = @{}
    foreach ($p in $Privileges) { $res[$p] = [WELA.PrivHelper]::Enable($p) }
    return $res
}

function Test-WelaAuditRulePresent {
    # Per-rule requirements can be narrower than the full configured ACE.
    param($Observation, [string]$Rights)
    $required = if ($Observation.Kind -eq 'Registry') { [int][Security.AccessControl.RegistryRights]$Rights }
                else { [int][Security.AccessControl.FileSystemRights]$Rights }
    return ($required -gt 0 -and ($Observation.SuccessMask -band $required) -eq $required)
}

function Set-WelaRegistrySacl {
    # Use the same raw SACL-only writer as files and services. RegistryAuditRule
    # can coalesce an existing ACE with the new one, complicating rollback.
    param($Target, $Journal)
    $label = $Target.Display
    try { $change = Get-WelaIisSaclChange $Target -ExplicitScope }
    catch {
        if ((Get-WelaSaclErrorState $_.Exception) -ne 'Absent') { throw }
        if (-not $Target.Provision) {
            Write-Host "[SKIPPED] $label : not present on this host (not created)" -ForegroundColor DarkYellow
            return
        }
        # Record the absence before provisioning. A rollback never deletes
        # registry keys, even if they were empty when WELA created them.
        Write-WelaSaclRecord $Journal @{ Group = 'Provision'; Key = $label }
        if ($Target.NativeName.StartsWith('USERS\')) { $base = [Microsoft.Win32.Registry]::Users }
        else { $base = [Microsoft.Win32.Registry]::LocalMachine }
        $key = $base.CreateSubKey(($Target.NativeName -split '\\',2)[1])
        if (-not $key) { throw "Cannot provision $label." }
        $key.Close()
        $change = Get-WelaIisSaclChange $Target -ExplicitScope
    }
    if ($change.Before -ceq $change.After) {
        Write-Host "[SKIPPED] $label : SACL already present ($($Target.Note))" -ForegroundColor Yellow
        return
    }
    if ((Set-WelaBackedUpSacl $Journal $Target $change) -eq 'Protected') {
        Write-Host "[SKIPPED] $label : Windows denied the registry audit write. Check coverage with audit-sacl." -ForegroundColor DarkYellow
        return
    }
    Write-Host "[OK] $label  ($($Target.Note))" -ForegroundColor Green
}

function Invoke-WelaSaclHiveCommand {
    param([string[]]$Arguments)
    # In Windows PowerShell 5.1, redirected native stderr can terminate the
    # caller before it sees reg.exe's exit code. Scope the preferences to this call.
    $reg = Get-Command -Name "$env:SystemRoot\System32\reg.exe" -CommandType Application -ErrorAction Stop
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & $reg @Arguments 2>&1
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Message = (@($output) -join ' ') }
}

function Open-WelaSaclProfile {
    param($UserProfile)
    if ($UserProfile.Loaded) { return $UserProfile.Sid }
    $hive = "$($UserProfile.Path)\NTUSER.DAT"
    if (Test-WelaLocalSaclPath $hive) { throw 'Expected NTUSER.DAT to be a file.' }
    $mount = "WELA_$([guid]::NewGuid().ToString('N'))"
    $result = Invoke-WelaSaclHiveCommand @('load', "HKU\$mount", $hive)
    if ($result.ExitCode -ne 0) { throw "Cannot load profile $($UserProfile.Sid) ($($result.Message))." }
    return $mount
}

function Close-WelaSaclProfile {
    param([string]$Mount)
    if ($Mount -cnotmatch '\AWELA_[a-f0-9]{32}\z') { return }
    for ($i = 0; $i -lt 2; $i++) {
        if ($i) { Start-Sleep -Milliseconds 500 }
        [gc]::Collect()
        [gc]::WaitForPendingFinalizers()
        $result = Invoke-WelaSaclHiveCommand @('unload', "HKU\$Mount")
        if ($result.ExitCode -eq 0) { return }
    }
    throw "Could not unload hive HKU\$Mount after two attempts. Check whether it remains mounted. $($result.Message)"
}

# A registry audit entry has no owner or provenance. Only the two well-known
# legacy shapes can be retired, and only with explicit operator consent.
$WelaServicesRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$WelaWinSockParameters = "$WelaServicesRoot\WinSock2\Parameters"

function Get-WelaServiceNames {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services',
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree, [System.Security.AccessControl.RegistryRights]'QueryValues,EnumerateSubKeys')
    if (-not $key) { throw 'Services registry key is unavailable.' }
    try { $key.GetSubKeyNames() } finally { $key.Close() }
}

function Assert-WelaServiceMigrationPlan {
    # Reject incomplete/custom plans before any policy or SACL changes.
    param($Definitions)
    $required = @{
        '' = @(0x10006,198)
        '\*\Parameters' = @(2,192)
        '\*\NetworkProvider' = @(2,192)
        '\*\Instances' = @(2,194)
        '\*\Parameters\Instances' = @(2,194)
        '\null\Instance' = @(2,194)
        '\W32Time\TimeProviders' = @(0x10006,194)
        '\EventLog' = @(2,198)
        '\PortProxy' = @(6,194)
        '\BFE\Parameters\Policy\Persistent\Filter' = @(2,194)
    }
    foreach ($name in 'DomainProfile','StandardProfile','PublicProfile') {
        $required["\SharedAccess\Parameters\FirewallPolicy\$name"] = @(2,194)
    }
    foreach ($def in $Definitions) {
        if ($def.Group -ne 'default' -or $def.Provision) { continue }
        $suffix = $def.Path.Substring($script:WelaServicesRoot.Length)
        $spec = $required[$suffix]
        if ($spec -and ($def.Mask -band $spec[0]) -eq $spec[0] -and $def.Flags -eq $spec[1]) {
            $required.Remove($suffix)
        }
    }
    if ($required.Count) { throw "Incomplete service migration plan. Check the targets below $script:WelaServicesRoot or run update-rules." }
}

function Test-WelaExplicitServiceEntry {
    # Inherited coverage or the old full-tree entry would disappear on migration.
    # Require the replacement's own scope, including NoPropagateInherit.
    param($Aces, $Target)
    $scope = $Target.Flags -band 0x3F
    $explicit = @($Aces | Where-Object { ($_.Flags -band 0x3F) -eq $scope })
    return Test-WelaIisSaclCompliant $explicit $Target
}

function Set-WelaServiceEntry {
    param($Target, [switch]$AllowAbsent, $Journal, [switch]$SkipDeniedWrite)
    # Only the initial lookup can establish absence. A key disappearing between
    # the first read, the write and verification is an incomplete installation.
    try { $change = Get-WelaIisSaclChange $Target -ExplicitScope }
    catch {
        if ($AllowAbsent -and (Get-WelaSaclErrorState $_.Exception) -eq 'Absent') { return 'Absent' }
        throw
    }
    if ($change.Before -ceq $change.After) { return 'Present' }
    if ((Set-WelaServiceImage $Target $change -Journal $Journal) -eq 'Protected') {
        # Ordinary runs leave inherited entries intact. Migration must prove
        # that removing a parent entry cannot lose coverage on a protected key.
        if ($SkipDeniedWrite) { return 'Protected' }
        if (Test-WelaDefenderServiceTarget $Target) {
            $existing = @(Read-WelaIisSaclAces $Target)
            if (-not (Test-WelaInheritedServiceAudit $existing $Target)) {
                return 'Protected'
            }
        }
        throw [ComponentModel.Win32Exception]::new(5)
    }
    if (-not (Test-WelaExplicitServiceEntry @(Read-WelaIisSaclAces $Target) $Target)) {
        throw 'The replacement audit entry did not read back.'
    }
    return 'Added'
}

function Set-WelaServiceImage {
    param($Target, $Change, $Journal)
    Set-WelaBackedUpSacl $Journal $Target $Change
}

function Get-WelaLegacyServiceIndex {
    param($Aces, [int]$Mask)
    for ($i = 0; $i -lt $Aces.Count; $i++) {
        $entry = $Aces[$i]
        # Ordinary, explicit Everyone, Success + Failure, container inheritance,
        # no other flags. Conditional, inherited and broader entries stay intact.
        if ($entry.Ordinary -and $entry.Sid -eq 'S-1-1-0' -and $entry.Flags -eq 0xC2 -and $entry.Mask -eq $Mask) {
            $i
        }
    }
}

function Get-WelaServiceTrim {
    param($Target, [switch]$DetectOnly)
    if ($Target.Display -eq $script:WelaServicesRoot) { $mask = 0x10006 }
    elseif ($Target.Display -eq $script:WelaWinSockParameters) { $mask = 6 }
    else { throw "Unexpected migration target: $($Target.Display)" }
    $acl = Read-WelaIisRawSacl $Target
    $rows = @(ConvertTo-WelaIisAceRows $acl)
    $matchesFound = @(Get-WelaLegacyServiceIndex $rows $mask)
    # An ordinary run only warns. Never construct a removal or reject duplicates.
    if ($DetectOnly) { if ($matchesFound.Count) { return $true }; return }
    if (-not (Test-WelaExplicitServiceEntry $rows $Target)) { throw "Missing replacement on $($Target.Display)." }
    if (-not $matchesFound.Count) { return }
    if ($matchesFound.Count -gt 1) { throw "Ambiguous duplicate entries on $($Target.Display). Review them manually." }
    $before = ConvertTo-WelaIisSaclImage $acl
    $acl.RemoveAce($matchesFound[0])
    return [pscustomobject]@{ Target = $Target; Mask = $mask; Before = $before; After = (ConvertTo-WelaIisSaclImage $acl) }
}

function Assert-WelaServiceReplacements {
    param($Targets)
    foreach ($item in $Targets) {
        if (-not (Test-WelaExplicitServiceEntry @(Read-WelaIisSaclAces $item) $item)) {
            throw "The replacement audit entry is missing on $($item.Display)."
        }
    }
}

function Complete-WelaServiceMigration {
    param($Roots, $Replacements, [switch]$Migrate, $Journal)
    # A parent change can alter the inherited part of the child SACL. Plan and
    # apply the WinSock change first. Keep Services intact until the last write.
    $changes = @(foreach ($key in $script:WelaWinSockParameters, $script:WelaServicesRoot) {
        if ($Roots.ContainsKey($key)) { Get-WelaServiceTrim $Roots[$key] -DetectOnly:(-not $Migrate) }
    })
    if (-not $changes.Count) { return }
    if (-not $Migrate) {
        Write-Host '[WARN] Existing broad service auditing was preserved. Review its origin before using -MigrateServiceAuditing.' -ForegroundColor DarkYellow
        return
    }
    # Re-read every confirmed target before removing anything. A parent write
    # can change inherited entries below it, so check the final state as well.
    Assert-WelaServiceReplacements $Replacements
    $applied = [Collections.Generic.List[object]]::new()
    try {
        foreach ($change in $changes) {
            if ((Set-WelaServiceImage $change.Target $change -Journal $Journal) -eq 'Protected') {
                throw "Windows denied the migration write on $($change.Target.Display)."
            }
            $applied.Add($change)
            $rows = @(Read-WelaIisSaclAces $change.Target)
            if (@(Get-WelaLegacyServiceIndex $rows $change.Mask).Count -or
                -not (Test-WelaExplicitServiceEntry $rows $change.Target)) {
                throw "Could not verify the upgrade on $($change.Target.Display)."
            }
        }
        Assert-WelaServiceReplacements $Replacements
    } catch {
        $problem = $_.Exception.Message
        # Restore only the previous audit right, without overwriting other edits.
        foreach ($change in $applied) {
            $restore = $change.Target.PSObject.Copy()
            $restore.Flags = 0xC2
            $restore.Mask = $change.Mask
            try { $null = Set-WelaServiceEntry $restore -Journal $Journal }
            catch { Write-Host "[ERROR] Could not restore the legacy entry on $($restore.Display): $_" -ForegroundColor Red }
        }
        throw "Service audit migration failed. Check the affected keys. $problem"
    }
    foreach ($change in $changes) {
        Write-Host "[OK] $($change.Target.Display) : replaced the old audit entry" -ForegroundColor Green
    }
}

function Set-WelaServiceAuditing {
    param($Definitions, [switch]$Migrate, $Journal)
    $objects = @(Get-WelaSaclObjects $Definitions)
    $blocked = @($objects | Where-Object Status)
    if ($blocked.Count) { throw "Cannot enumerate service audit targets. No service entries changed. $($blocked[0].Detail)" }
    $roots = @{}
    $replacements = [Collections.Generic.List[object]]::new()
    $failed = 0
    $seen = @{}
    foreach ($group in @($objects | Group-Object Key)) {
        $counts = @{ Added = 0; Present = 0; Absent = 0; Protected = 0; Failed = 0 }
        foreach ($target in $group.Group) {
            # Some rules name a specific Parameters key as well as the service template.
            $id = "$($target.NativeName)|$($target.Mask)|$($target.Flags)"
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            try {
                $status = Set-WelaServiceEntry $target -Journal $Journal -AllowAbsent:($target.Display -ne $script:WelaServicesRoot) -SkipDeniedWrite:(-not $Migrate)
                $counts[$status]++
                if ($status -eq 'Absent') { continue }
                if ($status -eq 'Protected') {
                    Write-Host "[WARN] $($target.Display) : Windows denied the audit change. Check coverage with audit-sacl." -ForegroundColor DarkYellow
                    continue
                }
                if ($Migrate -and $target.Group -eq 'default') { $replacements.Add($target) }
                if ($target.Group -eq 'default' -and $target.Display -in $script:WelaServicesRoot,$script:WelaWinSockParameters) {
                    $roots[$target.Display] = $target
                }
            } catch {
                if ($Journal.Failed) { throw }
                $counts.Failed++
                $failed++
                Write-Host "[ERROR] $($target.Display) : $($_.Exception.GetBaseException().Message)" -ForegroundColor Red
            }
        }
        if (-not ($counts.Added + $counts.Present + $counts.Absent + $counts.Protected + $counts.Failed)) { continue }
        $summary = "$($group.Name) : $($counts.Added) added, $($counts.Present) already present, $($counts.Absent) absent, $($counts.Protected) protected, $($counts.Failed) failed"
        if ($counts.Failed -or $counts.Protected) { Write-Host "[WARN] $summary" -ForegroundColor DarkYellow }
        elseif ($counts.Added) { Write-Host "[OK] $summary" -ForegroundColor Green }
        else { Write-Host "[SKIPPED] $summary" -ForegroundColor Yellow }
    }
    if ($failed) { throw "Could not verify $failed service audit target(s). No legacy entries were removed." }
    if ($Migrate -and -not $roots.ContainsKey($script:WelaServicesRoot)) { throw 'Cannot verify the Services replacement.' }
    Complete-WelaServiceMigration $roots $replacements -Migrate:$Migrate -Journal $Journal
}

function Set-AuditSacl {
    param([switch]$Auto, [switch]$IncludeNoisy, [switch]$MigrateServiceAuditing,
          [string[]]$Control = @('AuditPolicy', 'Sacl'))
    $ErrorActionPreference = 'Stop'
    $priv = Enable-WelaPrivilege
    if (-not $priv['SeSecurityPrivilege']) { throw 'SeSecurityPrivilege could not be enabled. Cannot apply audit settings.' }
    $plan = @()
    if ($Control -contains 'AuditPolicy') {
        $plan += 'Enable success and failure auditing for File System, Registry and Handle Manipulation.'
    }
    if ($Control -contains 'Sacl') {
        $targets = Read-WelaSaclCatalog
        $definitions = @(Get-WelaSaclDefinitions $targets -IncludeNoisy:$IncludeNoisy)
        if (-not $definitions.Count) { throw 'No SACL targets were configured.' }
        $services = @($definitions | Where-Object Service)
        if ($MigrateServiceAuditing) {
            Assert-WelaServiceMigrationPlan $services
            Write-Host '[WARN] After verification, replace matching broad Services and WinSock2 entries. Identical administrator entries cannot be distinguished.' -ForegroundColor DarkYellow
        }
        if ($IncludeNoisy) {
            if (-not $targets.noisy) { throw 'Missing optional targets. Run update-rules first.' }
            Write-Host '[WARN] Optional targets can produce many Security events, including service and browser reads.' -ForegroundColor DarkYellow
        }
        $plan += "Apply $($definitions.Count) targeted audit definitions. Missing provisionable registry keys will be kept after restore."
        if ($definitions.User -contains $true) { $plan += 'Include local user profiles and the Default template. Offline hives may be mounted temporarily.' }
    }
    foreach ($line in $plan) { Write-Host "  - $line" }
    if (-not $Auto -and (Read-Host 'Apply changes? (Y/n)') -notin @('','Y','y')) {
        Write-Host 'Aborted. Nothing was changed.' -ForegroundColor Yellow
        return
    }

    $journal = New-WelaSaclBackup
    try {
        if ($Control -contains 'AuditPolicy') { Enable-WelaSaclPolicies $journal }
        if ($Control -contains 'Sacl') {
            $ordinary = @($definitions | Where-Object { -not $_.Service })
            $failed = 0
            $unloadFailures = 0
            $profiles = @()
            if ($ordinary.User -contains $true) {
                Write-Host 'Enumerating user profiles for per-user SACLs...'
                $profiles = @(Get-WelaUserProfiles)
                Write-Host "Found $($profiles.Count) profile(s) (incl. Default template)."
            }
            # First the machine, then one profile at a time. The same validated
            # target expansion is used in audit-sacl and in restore.
            foreach ($prof in (@($null) + $profiles)) {
                $userRoot = $null
                if ($prof -and @($ordinary | Where-Object { $_.User -and $_.Kind -eq 'Registry' }).Count) {
                    try { $userRoot = Open-WelaSaclProfile $prof }
                    catch { Write-Host "[SKIPPED] hive $($prof.Sid) : $_" -ForegroundColor DarkYellow }
                }
                try {
                    foreach ($target in (Get-WelaSaclObjects $ordinary $prof $userRoot)) {
                        if ($target.Status -eq 'Offline') { continue }
                        try {
                            if ($target.Kind -eq 'Registry') { Set-WelaRegistrySacl $target $journal }
                            else { Set-WelaSaclFiles $target $journal }
                        } catch {
                            if ($journal.Failed) { throw }
                            $failed++
                            Write-Host "[ERROR] $($target.Display) : $_" -ForegroundColor Red
                        }
                    }
                } finally {
                    # Cleanup must not mask a backup failure or prevent work on
                    # other profiles. Report the mount so an operator can check it.
                    try { Close-WelaSaclProfile $userRoot }
                    catch {
                        $unloadFailures++
                        Write-Host "[ERROR] Profile $($prof.Sid): $_" -ForegroundColor Red
                    }
                }
            }
            if ($services.Count) {
                $migrate = $MigrateServiceAuditing -and -not ($failed -or $unloadFailures)
                if ($MigrateServiceAuditing -and -not $migrate) {
                    Write-Host '[WARN] Earlier errors prevented migration. Legacy service audit entries will be kept.' -ForegroundColor DarkYellow
                }
                Set-WelaServiceAuditing $services -Migrate:$migrate -Journal $journal
            }
            if ($failed -or $unloadFailures) {
                throw "Audit target failures: $failed. Profile hive unload failures: $unloadFailures. Review the errors above."
            }
        }
        if ($journal.Count -eq $journal.Skipped.Count) { Write-Host 'No audit settings changed for the selected controls.' }
        Write-Host 'Finished applying targets. Review skipped objects and run audit-sacl to check coverage.' -ForegroundColor Cyan
    } finally { Complete-WelaSaclBackup $journal }
}

function Get-WelaUserProfiles {
    # Enumerate real user profiles from ProfileList (SID + path + whether the hive is loaded),
    # plus the Default profile template so SACLs propagate to future users.
    $result = @()
    $pl = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    foreach ($k in (Get-ChildItem -LiteralPath $pl -ErrorAction SilentlyContinue)) {
        $sid = $k.PSChildName
        if ($sid -notmatch '^S-1-(5-21|12-1)-\d+(-\d+)*$') { continue }   # local/domain (S-1-5-21) + Entra/Azure AD (S-1-12-1) users; skip system SIDs
        $p = (Get-ItemProperty -LiteralPath $k.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
        if (-not $p) { continue }
        $loaded = Test-Path -LiteralPath "Microsoft.PowerShell.Core\Registry::HKEY_USERS\$sid"
        if (-not $loaded) {
            # ProfileList may outlive a deleted profile. Only skip confirmed
            # missing local folders. Keep inaccessible or redirected paths
            # unverified and never follow a junction or query a network share.
            try {
                if (-not (Test-WelaLocalSaclPath $p.TrimEnd('\'))) { continue }
            } catch {
                if ((Get-WelaSaclErrorState $_.Exception) -eq 'Absent') { continue }
            }
        }
        $result += [pscustomobject]@{ Sid = $sid; Path = $p; Loaded = $loaded }
    }
    $def = Join-Path $env:SystemDrive "Users\Default"
    if (Test-Path -LiteralPath $def) { $result += [pscustomobject]@{ Sid = "DEFAULT"; Path = $def; Loaded = $false } }
    return $result
}

# ---------------------------------------------------------------------------------------------
# audit-iis: the logging that the NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705)
# detections need on an IIS server.
# - The Hayabusa rules read Security 4663, which Windows writes only when File System/Registry
#   success auditing is enabled AND the object has an audit entry (SACL).
# - Kumade's sigma-scan rules read IIS W3C text logs, which need the right fields and every
#   request logged.
# - Recommended DFIR logging (extra W3C fields, X-Forwarded-For, the ETW copy and the IIS
#   configuration log) is reported and configured separately as DfirLogging.
# Audit is read-only. Configure never creates missing audit targets.
# ---------------------------------------------------------------------------------------------
$WelaIisFileSystemGuid = '0CCE921D-69AE-11D9-BED3-505054503030'
$WelaIisRegistryGuid   = '0CCE921E-69AE-11D9-BED3-505054503030'
$WelaSaclWriteGuids = [ordered]@{
    'File System' = $WelaIisFileSystemGuid
    'Registry' = $WelaIisRegistryGuid
    'Handle Manipulation' = '0CCE9223-69AE-11D9-BED3-505054503030'
}
$WelaSaclPolicyGuids = @{
    Registry = $WelaIisRegistryGuid
    FileSystem = $WelaIisFileSystemGuid
    DetailedFileShare = '0CCE9244-69AE-11D9-BED3-505054503030'
}
$WelaIisEveryone       = 'S-1-1-0'
$WelaSaclBackupPattern = '\AWELA-SACL-[0-9]{8}-[0-9]{6}-[a-f0-9]{12}\z'
$WelaIisBackupPattern  = '\AWELA-[0-9]{8}-[0-9]{6}-[a-f0-9]{12}\z'
# c-uri is cs-uri-stem plus cs-uri-query. The IIS2Bleed rules also match sc-status, sc-substatus
# and sc-win32-status, and its correlation groups requests by c-ip within a time window.
# time-taken and sc-status help prioritize suspicious requests. Neither proves execution.
# cs(User-Agent), cs-username and cs-method give the analyst context for the request.
$WelaIisW3cFields = @('Date', 'Time', 'ClientIP', 'UriStem', 'UriQuery', 'HttpStatus', 'HttpSubStatus', 'Win32Status', 'Method', 'UserName', 'UserAgent', 'TimeTaken')
# A central log mixes sites. Per-site logs already have a W3SVC<n> directory.
$WelaIisCentralW3cFields = $WelaIisW3cFields + 'SiteName'
# Recommended for investigations (DFIR) but not read by the detection rules, so audit-iis
# reports them separately (DfirLogging). Most of this cannot be recovered later:
# sc-bytes/cs-bytes show data volume (exfiltration, uploads, web shells being written),
# cs-host the targeted virtual host, s-ip/s-port the binding, cs(Referer) navigation chains,
# cs-version a weak client fingerprint and s-computername the server once logs are combined.
# cs(Cookie) stays off: it is large and holds session tokens.
$WelaIisDfirW3cFields = @('BytesSent', 'BytesRecv', 'Host', 'ServerIP', 'ServerPort', 'Referer', 'ProtocolVersion', 'ComputerName')
# Behind a load balancer, proxy, WAF or CDN, c-ip is the proxy. IIS 8.5 and later can log the
# client address from this request header as a custom field (site logs only, not central W3C).
$WelaIisXffArgument = "customFields.[logFieldName='X-Forwarded-For',sourceName='X-Forwarded-For',sourceType='RequestHeader']"
# Microsoft-IIS-Logging/Logs receives the W3C records when logTargetW3C includes ETW (IIS 8.5+), a
# copy that survives deletion of the log files and can be forwarded. The configuration log
# records changes such as an added native module or handler. 128 MB matches the size WELA's
# baseline uses for other operational logs.
$WelaIisEventLogs = @(
    [pscustomobject]@{ Name = 'Microsoft-IIS-Logging/Logs'; MinSize = 128MB }
    [pscustomobject]@{ Name = 'Microsoft-IIS-Configuration/Operational'; MinSize = 128MB }
)
$WelaIisRules = @(
    [pscustomobject]@{ Id = '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5'; Title = 'IIS Worker Reading ASP.NET Web Administration Page From WinSxS'; Cve = 'CVE-2026-142748'; Source = 'Hayabusa, SigmaHQ #6747'; Needs = 'FileSystem' }
    [pscustomobject]@{ Id = '8a02565f-8de3-49f1-a0cf-9e10a797632e'; Title = 'ASP.NET Auto-Generated Machine Key Registry Access'; Cve = 'CVE-2026-142748'; Source = 'Hayabusa, SigmaHQ #6750'; Needs = 'Registry' }
    [pscustomobject]@{ Id = 'kumade-sigma-scan-nemesiis'; Title = 'NemesIIS request rules'; Cve = 'CVE-2026-142748'; Source = 'Kumade sigma-scan'; Needs = 'W3c'; Fields = @('Date', 'Time', 'UriStem', 'UriQuery', 'HttpStatus', 'TimeTaken', 'UserAgent') }
    [pscustomobject]@{ Id = 'kumade-sigma-scan-iis2bleed'; Title = 'IIS2Bleed request rules and correlation'; Cve = 'CVE-2026-145705'; Source = 'Kumade sigma-scan'; Needs = 'W3c'; Fields = @('Date', 'Time', 'ClientIP', 'UriStem', 'HttpStatus', 'HttpSubStatus', 'Win32Status', 'SiteName') }
    # The bypass rules exclude other exploit indicators in c-uri, including cs-uri-query.
    [pscustomobject]@{ Id = 'kumade-sigma-scan-cve-2026-105519'; Title = 'IIS access bypass request rules and correlation'; Cve = 'CVE-2026-105519'; Source = 'Kumade sigma-scan'; Needs = 'W3c'; Fields = @('Date', 'Time', 'ClientIP', 'UriStem', 'UriQuery', 'HttpStatus', 'UserName', 'SiteName') }
)

function Initialize-WelaIisNative {
    if ('WELA.IisNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace WELA {
    public static class IisNative {
        [StructLayout(LayoutKind.Sequential)]
        private struct AuditPolicyInformation { public Guid Subcategory; public UInt32 Information; public Guid Category; }
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditQuerySystemPolicy([In] Guid[] subcategories, UInt32 count, out IntPtr policy);
        [DllImport("advapi32.dll")]
        private static extern void AuditFree(IntPtr buffer);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern UInt32 GetNamedSecurityInfo(string name, int type, UInt32 info, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern UInt32 SetNamedSecurityInfo(string name, int type, UInt32 info, IntPtr owner, IntPtr group, IntPtr dacl, byte[] sacl);
        [DllImport("advapi32.dll")]
        private static extern UInt32 GetSecurityDescriptorLength(IntPtr descriptor);
        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);
        private const UInt32 SaclSecurityInformation = 8;

        // Success = 1, failure = 2. auditpol /get prints localized text, so query the API instead.
        public static int QueryAuditPolicy(Guid subcategory) {
            IntPtr buffer;
            if (!AuditQuerySystemPolicy(new Guid[] { subcategory }, 1, out buffer)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                if (buffer == IntPtr.Zero) throw new InvalidOperationException("The audit policy query returned no data.");
                AuditPolicyInformation policy = (AuditPolicyInformation)Marshal.PtrToStructure(buffer, typeof(AuditPolicyInformation));
                if (policy.Subcategory != subcategory) throw new InvalidOperationException("The audit policy query returned another subcategory.");
                if (policy.Information > 4) throw new InvalidOperationException("Unexpected audit policy flags " + policy.Information + ".");
                return (int)(policy.Information & 3);
            } finally { AuditFree(buffer); }
        }

        // Reads only the SACL (SeSecurityPrivilege must be enabled). Owner, group and DACL are not requested.
        public static byte[] ReadSacl(string name, int type) {
            IntPtr descriptor;
            UInt32 error = GetNamedSecurityInfo(name, type, SaclSecurityInformation, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out descriptor);
            if (error != 0) throw new Win32Exception((int)error);
            try {
                byte[] bytes = new byte[GetSecurityDescriptorLength(descriptor)];
                Marshal.Copy(descriptor, bytes, 0, bytes.Length);
                return bytes;
            } finally { LocalFree(descriptor); }
        }

        // Writes only the SACL. Owner, group and DACL are left untouched, so this also works on
        // TrustedInstaller-owned files where administrators cannot change the DACL.
        public static void WriteSacl(string name, int type, byte[] sacl) {
            UInt32 error = SetNamedSecurityInfo(name, type, SaclSecurityInformation, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sacl);
            if (error != 0) throw new Win32Exception((int)error);
        }
    }
}
'@
}

function Get-WelaIisAuditPolicyMask {
    param([string]$Guid)
    Initialize-WelaIisNative
    return [WELA.IisNative]::QueryAuditPolicy([guid]$Guid)
}

function Get-WelaIisPrecedence {
    # "Audit: Force audit policy subcategory settings to override audit policy category settings".
    # Without it, a legacy category policy (for example from a GPO) can override the subcategories.
    $key = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop
    if ($key.GetValueNames() -notcontains 'SCENoApplyLegacyAuditPolicy') { return [pscustomobject]@{ State = 'NotConfigured'; Value = $null; Type = $null } }
    $value = $key.GetValue('SCENoApplyLegacyAuditPolicy')
    $type = $key.GetValueKind('SCENoApplyLegacyAuditPolicy').ToString()
    $state = if ($type -ne 'DWord' -or $value -notin @(0, 1)) { 'Unknown' } elseif ($value -eq 1) { 'Enabled' } else { 'Disabled' }
    return [pscustomobject]@{ State = $state; Value = $value; Type = $type }
}

function Invoke-WelaIisAuditpol {
    # Change the success bit only. Never import system-wide policy from a backup.
    param([string]$Guid, [switch]$DisableSuccess)
    $flag = if ($DisableSuccess) { '/success:disable' } else { '/success:enable' }
    $output = & (Join-Path $env:SystemRoot 'System32\auditpol.exe') /set "/subcategory:{$Guid}" $flag 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed ($LASTEXITCODE): $(@($output) -join ' ')" }
}

function Get-WelaIisAutoGenKeyPaths {
    # ASP.NET keeps auto-generated machine keys under AutoGenKeys of each runtime version.
    # Only existing keys are returned: a missing key is never created.
    $roots = @('SOFTWARE\Microsoft\ASP.NET')
    if ([Environment]::Is64BitOperatingSystem) { $roots += 'SOFTWARE\WOW6432Node\Microsoft\ASP.NET' }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        foreach ($root in $roots) {
            $key = $base.OpenSubKey($root)
            if (-not $key) { continue }
            try {
                foreach ($version in @($key.GetSubKeyNames() | Sort-Object)) {
                    $child = $key.OpenSubKey($version)
                    if (-not $child) { continue }
                    try {
                        $name = @($child.GetSubKeyNames() | Where-Object { $_ -ieq 'AutoGenKeys' }) | Select-Object -First 1
                        if ($name) { "$root\$version\$name" }
                    } finally { $child.Close() }
                }
            } finally { $key.Close() }
        }
    } finally { $base.Close() }
}

function Get-WelaIisWebAdminFiles {
    # The legacy ASP.NET Web Administration default.aspx files in the component store.
    # Published NemesIIS exploit chains compile one of them as a carrier.
    $store = Join-Path $env:SystemRoot 'WinSxS'
    foreach ($directory in @([IO.Directory]::EnumerateDirectories($store, '*aspnet_webadmin*') | Sort-Object)) {
        if (([IO.File]::GetAttributes($directory) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        $file = Join-Path $directory 'default.aspx'
        if ([IO.File]::Exists($file) -and ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $file }
    }
}

function New-WelaIisServerManager {
    # Read effective pool settings (including applicationPoolDefaults) without
    # dumping the applicationPools configuration or requesting any passwords.
    if (-not ('Microsoft.Web.Administration.ServerManager' -as [type])) {
        Add-Type -LiteralPath ([IO.Path]::Combine([Environment]::SystemDirectory, 'inetsrv', 'Microsoft.Web.Administration.dll')) -ErrorAction Stop
    }
    [Microsoft.Web.Administration.ServerManager]::new()
}

function Resolve-WelaIisAccountSid {
    param([string]$Account)
    if ($Account.StartsWith('.\')) { $Account = [Environment]::MachineName + $Account.Substring(1) }
    ([Security.Principal.NTAccount]::new($Account)).Translate([Security.Principal.SecurityIdentifier]).Value
}

function Get-WelaIisLoadedProfileSids {
    # Exclude _Classes hives and non-SID mount points.
    [Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -cmatch '\AS-1-(?:5|12-1)(?:-[0-9]+)+\z' }
}

function Test-WelaIisProfileLoaded {
    param([string]$NativeName)
    return (@(Get-WelaIisLoadedProfileSids) -ccontains ($NativeName -split '\\')[1])
}

function Test-WelaIisRegisteredProfile {
    # A pool that has never created a profile has no existing hive to inspect.
    param([string]$Sid)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid")
        if (-not $key) { return $false }
        $key.Close()
        return $true
    } finally { $base.Close() }
}

function Open-WelaIisProfileKey {
    param([string]$Sid)
    [Microsoft.Win32.Registry]::Users.OpenSubKey("$Sid\Software\Microsoft\ASP.NET")
}

function Test-WelaIisAutoGenValues {
    # Read names only. AutoGenKeyFormat and AutoGenKeyCreationTime are metadata.
    param($Key)
    foreach ($version in $Key.GetSubKeyNames()) {
        if ($version -notmatch '\Av?[0-9]+(?:\.[0-9]+){2,3}\z') { continue }
        $child = $Key.OpenSubKey($version)
        if (-not $child) { continue }
        try {
            if ($child.GetValueNames() -match '\AAutoGenKey(?:V[0-9]+)?\z') { return $true }
        } finally { $child.Close() }
    }
    return $false
}

function Get-WelaIisProfileAutoGenKeys {
    # Leave profile loading to IIS. Old machine-wide keys do not indicate
    # whether a pool currently uses a profile, especially after a config change.
    $loaded = @(Get-WelaIisLoadedProfileSids)
    $seen = @{}
    $manager = New-WelaIisServerManager
    try {
        foreach ($pool in $manager.ApplicationPools) {
            $sid = $null
            $account = "IIS APPPOOL\$($pool.Name)"
            try {
                # An empty effective runtime means No Managed Code. Skip it before
                # deduplicating SIDs, since a classic ASP.NET pool can share the account.
                if ($pool.ManagedRuntimeVersion -ceq '') { continue }
                $model = $pool.ProcessModel
                if ($null -eq $model.LoadUserProfile) { throw 'Missing profile setting.' }
                if (-not $model.LoadUserProfile) { continue }
                switch ([string]$model.IdentityType) {
                    'ApplicationPoolIdentity' { $sid = Resolve-WelaIisAccountSid $account }
                    'SpecificUser' {
                        $account = $model.UserName
                        $sid = Resolve-WelaIisAccountSid $account
                    }
                    'NetworkService' { $sid = 'S-1-5-20'; $account = 'NetworkService' }
                    'LocalService'   { $sid = 'S-1-5-19'; $account = 'LocalService' }
                    'LocalSystem'    { $sid = 'S-1-5-18'; $account = 'LocalSystem' }
                    default { throw 'Unknown application pool identity type.' }
                }
                if (-not $sid) { throw 'Missing application pool identity.' }
                if ($seen.ContainsKey($sid)) { continue }
                $seen[$sid] = $true
                if ($loaded -cnotcontains $sid) {
                    if (Test-WelaIisRegisteredProfile $sid) {
                        [pscustomobject]@{ Sid = $sid; Account = $account; Loaded = $false }
                    }
                    continue
                }
                $key = Open-WelaIisProfileKey $sid
                if ($key) {
                    try { $found = Test-WelaIisAutoGenValues $key } finally { $key.Close() }
                    if ($found) {
                        [pscustomobject]@{ Sid = $sid; Account = $account; Loaded = $true }
                        continue
                    }
                }
                # Do not mistake a hive unloaded during discovery for a missing key.
                if (-not (Test-WelaIisProfileLoaded "USERS\$sid")) {
                    [pscustomobject]@{ Sid = $sid; Account = $account; Loaded = $false }
                }
            } catch {
                # One inaccessible profile must not hide the other targets.
                [pscustomobject]@{ Sid = $sid; Account = $account; Problem = "Could not resolve the identity or inspect the profile of IIS pool '$($pool.Name)'. Check the pool account and registry permissions." }
            }
        }
    } finally { $manager.Dispose() }
}

function Get-WelaIisSaclTargets {
    param([string[]]$RestoreKeys)
    $restore = $PSBoundParameters.ContainsKey('RestoreKeys')
    $targets = @()
    if (-not $restore -or @($RestoreKeys -like 'MACHINE\*').Count) {
        foreach ($path in @(Get-WelaIisAutoGenKeyPaths)) {
            # KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, success, inherited by subkeys (flags 0x40 | 0x02).
            $targets += [pscustomobject]@{ Kind = 'Registry'; Display = "HKLM\$path"; NativeName = "MACHINE\$path"; NativeType = 4; Rule = '8a02565f-8de3-49f1-a0cf-9e10a797632e'; Mask = 9; Flags = 66; Rights = 'QueryValues, EnumerateSubKeys; this key and subkeys'; Status = $null }
        }
    }
    $profiles = @()
    if ($restore) {
        # Rebuild only the exact parent keys from live SIDs. An IIS pool or
        # individual values may have disappeared since WELA set the parent SACL.
        # Restore still checks the current ACL against the protected backup.
        if (@($RestoreKeys -like 'USERS\*').Count) {
            foreach ($sid in @(Get-WelaIisLoadedProfileSids)) {
                if ($RestoreKeys -ccontains "USERS\$sid\Software\Microsoft\ASP.NET") {
                    $profiles += [pscustomobject]@{ Sid = $sid; Account = $sid; Loaded = $true }
                }
            }
        }
    } else {
        try { $profiles = @(Get-WelaIisProfileAutoGenKeys) }
        catch { $profiles = @([pscustomobject]@{ Problem = 'Cannot list IIS pool profiles. Check access to the IIS management API and HKEY_USERS.' }) }
    }
    foreach ($entry in $profiles) {
        $path = $null
        $display = 'IIS application pool profiles'
        $status = $null
        $detail = $null
        if ($entry.Sid) {
            $path = "USERS\$($entry.Sid)\Software\Microsoft\ASP.NET"
            $display = "HKU\$($entry.Sid)\Software\Microsoft\ASP.NET$(if ($entry.Account -ne $entry.Sid) { " ($($entry.Account))" })"
        } elseif ($entry.Account) { $display = "IIS application pool profile ($($entry.Account))" }
        # The read-only SACL inventory consumes Status and Detail directly.
        if ($entry.Problem) {
            $status = 'Unknown'
            $detail = $entry.Problem
        } elseif ($entry.Loaded -eq $false) {
            $status = 'Offline'
            $detail = "The user profile of $($entry.Account) is not loaded, so its audit entry cannot be read or added. Request a page from the application pool, then run audit-iis again. An entry added earlier stays in the profile."
        }
        $targets += [pscustomobject]@{
            Kind = 'Registry'; Display = $display; NativeName = $path; NativeType = 4
            Rule = '8a02565f-8de3-49f1-a0cf-9e10a797632e'; Mask = 9; Flags = 66
            Rights = 'QueryValues, EnumerateSubKeys; this key and subkeys'
            Loaded = $entry.Loaded; Account = $entry.Account; Status = $status; Detail = $detail
        }
    }
    if (-not $restore -or @($RestoreKeys -notmatch '^(MACHINE|USERS)\\').Count) {
        foreach ($path in @(Get-WelaIisWebAdminFiles)) {
            # FILE_READ_DATA, success (flag 0x40).
            $targets += [pscustomobject]@{ Kind = 'FileSystem'; Display = $path; NativeName = $path; NativeType = 1; Rule = '04e3d0da-e8f4-40b1-a6db-11bc3ca5aaf5'; Mask = 1; Flags = 64; Rights = 'ReadData'; Status = $null }
        }
    }
    return $targets
}

function ConvertTo-WelaIisAceRows {
    param($Acl)
    if (-not $Acl) { return }
    foreach ($ace in $Acl) {
        # A callback ACE may be conditional, so it cannot establish unconditional coverage.
        $ordinary = ($ace -is [System.Security.AccessControl.CommonAce]) -and -not $ace.IsCallback -and $ace.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::SystemAudit
        [pscustomobject]@{ Sid = $(if ($ordinary) { $ace.SecurityIdentifier.Value } else { '' }); Mask = $(if ($ordinary) { [int]$ace.AccessMask } else { 0 }); Flags = [int]$ace.AceFlags; Ordinary = $ordinary }
    }
}

function Read-WelaIisRawSacl {
    param($Target)
    Initialize-WelaIisNative
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new([WELA.IisNative]::ReadSacl($Target.NativeName, $Target.NativeType), 0)
    # A RawAcl is enumerable. Preserve the ACL object and its binary layout.
    return ,$descriptor.SystemAcl
}

function Read-WelaIisSaclAces {
    param($Target)
    return @(ConvertTo-WelaIisAceRows (Read-WelaIisRawSacl $Target))
}

function Get-WelaIisSaclMask {
    # Union split ACEs for the same scope and outcome, then intersect the required
    # scopes. Success on a parent and failure on a child cannot jointly cover either.
    param($Aces, [int]$Flags)
    $covered = -1
    foreach ($outcome in 0x40,0x80) {
        if (-not ($Flags -band $outcome)) { continue }
        $effective = 0
        $containers = 0
        $objects = 0
        foreach ($ace in @($Aces)) {
            if (-not $ace -or -not $ace.Ordinary -or $ace.Sid -cne $script:WelaIisEveryone) { continue }
            if (-not ($ace.Flags -band $outcome)) { continue }
            # INHERIT_ONLY does not apply here. INHERITED merely identifies the origin.
            if (-not ($ace.Flags -band 8)) { $effective = $effective -bor $ace.Mask }
            if (($ace.Flags -band 4) -and -not ($Flags -band 4)) { continue }
            if ($ace.Flags -band 2) { $containers = $containers -bor $ace.Mask }
            if ($ace.Flags -band 1) { $objects = $objects -bor $ace.Mask }
        }
        $covered = $covered -band $effective
        if ($Flags -band 2) { $covered = $covered -band $containers }
        if ($Flags -band 1) { $covered = $covered -band $objects }
    }
    return $covered
}

function Test-WelaIisSaclCompliant {
    param($Aces, $Target)
    $covered = Get-WelaIisSaclMask $Aces $Target.Flags
    return (($covered -band $Target.Mask) -eq $Target.Mask)
}

function ConvertTo-WelaIisSaclImage {
    param($Acl)
    if ($null -eq $Acl) { return '' }
    $binary = New-Object byte[] $Acl.BinaryLength
    $Acl.GetBinaryForm($binary, 0)
    return [Convert]::ToBase64String($binary)
}

function Get-WelaIisSaclChange {
    # Keep the original binary ACL, including any conditional and inherited entries.
    # An absent ACL and an ACL with zero entries are distinct.
    param($Target, [switch]$ExplicitScope)
    $acl = Read-WelaIisRawSacl $Target
    $before = ConvertTo-WelaIisSaclImage $acl
    $aces = @(ConvertTo-WelaIisAceRows $acl)
    $present = if ($ExplicitScope) { Test-WelaExplicitServiceEntry $aces $Target }
               else { Test-WelaIisSaclCompliant $aces $Target }
    if ($present) {
        return [pscustomobject]@{ Before = $before; After = $before }
    }
    if ($null -eq $acl) { $acl = [System.Security.AccessControl.RawAcl]::new([System.Security.AccessControl.GenericAcl]::AclRevision, 1) }
    $index = $acl.Count
    for ($i = 0; $i -lt $acl.Count; $i++) {
        if (([int]$acl[$i].AceFlags -band 0x10) -ne 0) { $index = $i; break }
    }
    $sid = [System.Security.Principal.SecurityIdentifier]::new($script:WelaIisEveryone)
    $acl.InsertAce($index, [System.Security.AccessControl.CommonAce]::new([System.Security.AccessControl.AceFlags]$Target.Flags, [System.Security.AccessControl.AceQualifier]::SystemAudit, $Target.Mask, $sid, $false, $null))
    return [pscustomobject]@{ Before = $before; After = (ConvertTo-WelaIisSaclImage $acl) }
}

function Set-WelaIisSaclImage {
    param($Target, [string]$Image)
    $binary = $null
    if ($Image.Length) {
        $binary = [Convert]::FromBase64String($Image)
        $null = [System.Security.AccessControl.RawAcl]::new($binary, 0)
    }
    [WELA.IisNative]::WriteSacl($Target.NativeName, $Target.NativeType, $binary)
}

function Add-WelaIisSaclAce {
    param($Target, $Backup)
    $change = Get-WelaIisSaclChange $Target
    if ($change.Before -ceq $change.After) { return $false }
    Start-WelaIisChange $Backup $Target.NativeName $change.Before
    Set-WelaIisSaclImage $Target $change.After
    return $true
}

function Get-WelaIisAppcmdPath {
    $path = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
    if (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop) { return $path }
    return $null
}

function Test-WelaIisWebService {
    # Check installation even when the service is stopped. Management tools alone are insufficient.
    Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC' -PathType Container -ErrorAction Stop
}

function Get-WelaIisHostState {
    try {
        if (-not (Test-WelaIisWebService)) {
            return [pscustomobject]@{ Status = 'NotInstalled'; Diagnostic = 'The IIS web service (W3SVC) is not installed. No settings will be changed.' }
        }
        if (-not (Get-WelaIisAppcmdPath)) { throw 'IIS is installed but appcmd.exe is unavailable. Check the IIS management tools.' }
        [pscustomobject]@{ Status = 'Installed'; Diagnostic = '' }
    } catch {
        [pscustomobject]@{ Status = 'Unknown'; Diagnostic = "Cannot verify IIS prerequisites. $_" }
    }
}

function Invoke-WelaIisAppcmd {
    param([string[]]$Arguments)
    $appcmd = Get-WelaIisAppcmdPath
    if (-not $appcmd) { throw 'IIS appcmd.exe is not installed.' }
    $output = & $appcmd @Arguments 2>&1
    $text = (@($output) | ForEach-Object { "$_" }) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "appcmd $($Arguments -join ' ') failed ($LASTEXITCODE): $text" }
    return $text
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
    # IIS stores flag lists as "Date, Time, ..." (comma and space).
    param([string]$Value)
    @(([string]$Value) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-WelaIisLogFileState {
    param($Element, $Fallback, [string[]]$RequiredFields = $script:WelaIisW3cFields)
    $read = {
        param($name)
        if ($Element -and $Element.HasAttribute($name)) { return $Element.GetAttribute($name) }
        if ($Fallback) { return $Fallback.$name }
        return $null
    }
    # IIS 8.5 and later list the custom fields that apply to a log. A site lists its own
    # entries, or the site defaults when it has none. Central W3C logs and IIS 8.0 and
    # earlier have no customFields element.
    $node = if ($Element) { $Element.SelectSingleNode('customFields') }
    $custom = New-Object System.Collections.Generic.List[object]
    if ($node) {
        foreach ($add in $node.SelectNodes('add')) {
            $custom.Add([pscustomobject]@{ logFieldName = $add.GetAttribute('logFieldName'); sourceName = $add.GetAttribute('sourceName'); sourceType = $add.GetAttribute('sourceType') })
        }
    } elseif ($Fallback -and $Fallback.PSObject.Properties['CustomFields']) {
        foreach ($field in @($Fallback.CustomFields)) { if ($field) { $custom.Add($field) } }
    }
    $supported = if ($Fallback) { [bool]($Fallback.PSObject.Properties['CustomFieldsSupported'] -and $Fallback.CustomFieldsSupported) } else { [bool]$node }
    [pscustomobject]@{
        logFormat = & $read 'logFormat'
        enabled = & $read 'enabled'
        logTargetW3C = & $read 'logTargetW3C'
        logExtFileFlags = & $read 'logExtFileFlags'
        RequiredFields = $RequiredFields
        CustomFields = $custom.ToArray()
        CustomFieldsSupported = $supported
    }
}

function Get-WelaIisLogFileMissing {
    param($LogFile)
    $missing = @()
    if ([string]$LogFile.logFormat -ne 'W3C') { $missing += 'logFormat=W3C' }
    if ([string]$LogFile.enabled -ne 'true') { $missing += 'enabled=true' }
    # IIS 8.0 and earlier have no logTargetW3C attribute and always write files.
    if ($LogFile.logTargetW3C -and (ConvertTo-WelaIisFlagList $LogFile.logTargetW3C) -notcontains 'File') { $missing += 'logTargetW3C includes File' }
    $flags = ConvertTo-WelaIisFlagList $LogFile.logExtFileFlags
    foreach ($field in $LogFile.RequiredFields) { if ($flags -notcontains $field) { $missing += $field } }
    return $missing
}

function Read-WelaIisCentralLog {
    $log = (Read-WelaIisAppcmdXml @('list', 'config', '-section:system.applicationHost/log', '/config:*')).SelectSingleNode('//*[@centralLogFileMode]')
    if (-not $log) { throw 'appcmd did not report system.applicationHost/log.' }
    $mode = $log.GetAttribute('centralLogFileMode')
    $central = $log.SelectSingleNode('centralW3CLogFile')
    if ($mode -eq 'CentralW3C' -and -not $central) { throw 'appcmd did not report centralW3CLogFile.' }
    $fallback = [pscustomobject]@{ logFormat = 'W3C'; enabled = $null; logTargetW3C = $null; logExtFileFlags = $null }
    [pscustomobject]@{ Mode = $mode; LogFile = Get-WelaIisLogFileState $central $fallback $script:WelaIisCentralW3cFields }
}

function Read-WelaIisSiteDefaults {
    $defaults = (Read-WelaIisAppcmdXml @('list', 'config', '-section:system.applicationHost/sites', '/config:*')).SelectSingleNode('//siteDefaults/logFile')
    if (-not $defaults) { throw 'appcmd did not report siteDefaults/logFile.' }
    Get-WelaIisLogFileState $defaults $null
}

function Read-WelaIisSites {
    param($SiteDefaults, [string]$Name)
    # Read explicit values separately so schema defaults do not hide siteDefaults.
    $sitesXml = Read-WelaIisAppcmdXml @('list', 'config', '-section:system.applicationHost/sites')
    foreach ($site in $sitesXml.SelectNodes('//site')) {
        if ($Name -and $site.GetAttribute('name') -cne $Name) { continue }
        $element = $site.SelectSingleNode('logFile')
        [pscustomobject]@{
            Name = $site.GetAttribute('name')
            Explicit = @(if ($element) { foreach ($attribute in @($element.Attributes)) { $attribute.Name } })
            LogFile = Get-WelaIisLogFileState $element $SiteDefaults
        }
    }
}

function Read-WelaIisWebSection {
    param([string]$Section, [string]$App)
    $arguments = @('list', 'config')
    if ($App) { $arguments += $App }
    Read-WelaIisAppcmdXml ($arguments + @("-section:system.webServer/$Section", '/config:*'))
}

function Read-WelaIisHttpLogging {
    param([string]$App = '')
    $node = (Read-WelaIisWebSection 'httpLogging' $App).SelectSingleNode('//*[@dontLog]')
    if (-not $node -or -not $node.HasAttribute('selectiveLogging')) { throw "appcmd did not report effective httpLogging settings for '$App'." }
    [pscustomobject]@{ Path = $App; dontLog = $node.GetAttribute('dontLog'); selectiveLogging = $node.GetAttribute('selectiveLogging') }
}

function Test-WelaIisLoggingModule {
    param([string]$App = '', [string]$Section = 'modules')
    $xml = Read-WelaIisWebSection $Section $App
    return [bool]$xml.SelectSingleNode("//add[@name='HttpLoggingModule']")
}

function Get-WelaIisLoggingState {
    $central = Read-WelaIisCentralLog
    $siteDefaults = $null
    $sites = @()
    if ($central.Mode -eq 'Site') {
        $siteDefaults = Read-WelaIisSiteDefaults
        $sites = @(Read-WelaIisSites $siteDefaults)
    }
    $module = [pscustomobject]@{
        Installed = Test-WelaIisLoggingModule -Section 'globalModules'
        Enabled = Test-WelaIisLoggingModule
    }
    # An application can remove an otherwise enabled module.
    $apps = (Read-WelaIisAppcmdXml @('list', 'app')).SelectNodes('//APP') | ForEach-Object { $_.GetAttribute('APP.NAME') } | Sort-Object
    $httpLogging = @(
        Read-WelaIisHttpLogging
        foreach ($app in $apps) {
            if (-not $app) { throw 'appcmd returned an application without a name.' }
            $entry = Read-WelaIisHttpLogging $app
            if ($module.Installed -and $module.Enabled -and -not (Test-WelaIisLoggingModule $app)) {
                $entry | Add-Member -NotePropertyName ModuleDisabled -NotePropertyValue $true
            }
            $entry
        }
    )
    [pscustomobject]@{
        CentralLogFileMode = $central.Mode; CentralW3C = $central.LogFile
        SiteDefaults = $siteDefaults; Sites = $sites; HttpLogging = $httpLogging; LoggingModule = $module
    }
}

function Test-WelaIisHttpLogging {
    param($Entry)
    ([string]$Entry.dontLog -eq 'false') -and ([string]$Entry.selectiveLogging -eq 'LogAll')
}

function Get-WelaIisAuditPolicyState {
    try {
        $precedence = Get-WelaIisPrecedence
        $fileSystem = Get-WelaIisAuditPolicyMask -Guid $script:WelaIisFileSystemGuid
        $registry = Get-WelaIisAuditPolicyMask -Guid $script:WelaIisRegistryGuid
        [pscustomobject]@{ Precedence = $precedence; FileSystem = $fileSystem; Registry = $registry; Error = $null }
    } catch { [pscustomobject]@{ Precedence = $null; FileSystem = $null; Registry = $null; Error = "$_" } }
}

function Get-WelaIisSaclPlan {
    try { $targets = @(Get-WelaIisSaclTargets) } catch { return [pscustomobject]@{ Status = 'Unknown'; Targets = @(); Diagnostic = "$_" } }
    $rows = @(foreach ($target in $targets) {
        $row = $target | Select-Object *, @{ n = 'Diagnostic'; e = { $_.Detail } }
        if ($target.Status) {
            if ($target.Status -eq 'Offline') { $row.Status = 'NotLoaded' }
            $row
            continue
        }
        $row.Status = 'Unknown'
        try {
            $row.Status = $(if (Test-WelaIisSaclCompliant @(Read-WelaIisSaclAces $target) $target) { 'AlreadyCompliant' } else { 'ChangeRequired' })
        } catch { $row.Diagnostic = "The SACL could not be read (run elevated; SeSecurityPrivilege is required): $_" }
        $row
    })
    $status = if (@($rows | Where-Object { $_.Status -in @('Unknown', 'NotLoaded') }).Count) { 'Unknown' } else { 'Read' }
    [pscustomobject]@{ Status = $status; Targets = $rows; Diagnostic = 'Missing keys and files are not created. AutoGenKeys exists only after ASP.NET has started an application pool. A pool that loads its user profile keeps its keys in that profile, which can be checked only while IIS has it loaded.' }
}

function Get-WelaIisW3cPlan {
    try { $state = Get-WelaIisLoggingState } catch { return [pscustomobject]@{ Status = 'Unknown'; State = $null; Scopes = @(); Diagnostic = "$_" } }
    $scopes = @()
    if (-not ($state.LoggingModule.Installed -and $state.LoggingModule.Enabled)) {
        $scopes += [pscustomobject]@{ Id = 'IIS HTTP Logging module'; Status = 'Blocked'; Missing = @('HttpLoggingModule'); Diagnostic = "The IIS HTTP Logging role service is not $(if ($state.LoggingModule.Installed) { 'enabled' } else { 'installed' }) (HttpLoggingModule), so IIS writes no W3C logs. Install it with 'Install-WindowsFeature Web-Http-Logging' or the DISM feature IIS-HttpLogging; WELA does not install Windows features." }
    }
    $mode = [string]$state.CentralLogFileMode
    if ($mode -eq 'CentralBinary') {
        $scopes += [pscustomobject]@{ Id = 'Central logging'; Status = 'Blocked'; Missing = @('centralLogFileMode=Site or CentralW3C'); Diagnostic = 'Central binary logging writes no W3C text logs. Changing centralLogFileMode changes where every site logs, so WELA leaves it to you.' }
    } elseif ($mode -eq 'CentralW3C') {
        $missing = @(Get-WelaIisLogFileMissing $state.CentralW3C)
        $scopes += [pscustomobject]@{ Id = 'Central W3C log'; Status = $(if ($missing.Count) { 'ChangeRequired' } else { 'AlreadyCompliant' }); Missing = $missing; Diagnostic = 'One central W3C log for all sites.' }
    } elseif ($mode -eq 'Site') {
        $missing = @(Get-WelaIisLogFileMissing $state.SiteDefaults)
        $scopes += [pscustomobject]@{ Id = 'Site defaults'; Status = $(if ($missing.Count) { 'ChangeRequired' } else { 'AlreadyCompliant' }); Missing = $missing; Diagnostic = 'Inherited by sites without their own logFile values.' }
        foreach ($site in $state.Sites) {
            $missing = @(Get-WelaIisLogFileMissing $site.LogFile)
            $status = if (-not $missing.Count) { 'AlreadyCompliant' } elseif (-not $site.Explicit.Count) { 'FollowsSiteDefaults' } else { 'ChangeRequired' }
            $scopes += [pscustomobject]@{ Id = "Site '$($site.Name)'"; Site = $site.Name; Status = $status; Missing = $missing; Diagnostic = $(if ($site.Explicit.Count) { "Own logFile values: $($site.Explicit -join ', ')" } else { 'Follows the site defaults.' }) }
        }
    } else {
        $scopes += [pscustomobject]@{ Id = 'Central logging'; Status = 'Unknown'; Missing = @(); Diagnostic = "Unknown centralLogFileMode '$mode'." }
    }
    foreach ($entry in $state.HttpLogging) {
        if ($entry.ModuleDisabled) {
            $scopes += [pscustomobject]@{ Id = "IIS HTTP Logging module for '$($entry.Path)'"; Status = 'Blocked'; Missing = @('HttpLoggingModule'); Diagnostic = 'HttpLoggingModule is disabled for this application. Check its effective system.webServer/modules configuration.' }
        }
        # Equal values do not establish inheritance. Recheck affected applications
        # after configuring the server and any parent applications.
        $ok = Test-WelaIisHttpLogging $entry
        $status = if ($ok) { 'AlreadyCompliant' } else { 'ChangeRequired' }
        $scopes += [pscustomobject]@{ Id = $(if ($entry.Path) { "Request logging for '$($entry.Path)'" } else { 'Request logging (server)' }); App = $entry.Path; Status = $status; Missing = @(if (-not $ok) { 'dontLog=false, selectiveLogging=LogAll' }); Diagnostic = "dontLog=$($entry.dontLog), selectiveLogging=$($entry.selectiveLogging)" }
    }
    $status = if (@($scopes | Where-Object { $_.Status -in @('Unknown', 'Blocked') }).Count) { 'Blocked' } else { 'Read' }
    $required = if ($mode -eq 'CentralW3C') { $script:WelaIisCentralW3cFields } else { $script:WelaIisW3cFields }
    [pscustomobject]@{ Status = $status; State = $state; Scopes = $scopes; Diagnostic = "Required W3C fields: $($required -join ', ')." }
}

function Get-WelaIisXffState {
    # Present: a custom field already logs the X-Forwarded-For request header, under any name.
    # Conflict: the name X-Forwarded-For (a unique key) is taken by another source.
    param($CustomFields)
    $present = $false
    foreach ($field in $CustomFields) {
        if (($field.sourceType -eq 'RequestHeader' -and $field.sourceName -ieq 'X-Forwarded-For') -or
            ($field.sourceType -eq 'ServerVariable' -and $field.sourceName -ieq 'HTTP_X_FORWARDED_FOR')) {
            $present = $true
        } elseif ($field.logFieldName -ieq 'X-Forwarded-For') {
            # An alias for the real header must not hide a misleading column.
            return "Conflict: the custom field X-Forwarded-For already logs $($field.sourceType) '$($field.sourceName)'. WELA does not replace it."
        }
    }
    if ($present) { return 'Present' }
    return 'Missing'
}

function ConvertTo-WelaIisCustomFieldText {
    param($CustomFields)
    (@($CustomFields | Where-Object { $_ } | ForEach-Object { "$($_.logFieldName)|$($_.sourceType)|$($_.sourceName)".ToLowerInvariant() }) -join ';')
}

function Get-WelaIisDfirMissing {
    # Missing recommended settings for one W3C log. Settings that this log cannot store
    # (central W3C logs, IIS 8.0 and earlier) are reported once as unsupported instead.
    param($LogFile)
    $missing = @()
    $flags = ConvertTo-WelaIisFlagList $LogFile.logExtFileFlags
    foreach ($field in $script:WelaIisDfirW3cFields) { if ($flags -notcontains $field) { $missing += $field } }
    if ($LogFile.CustomFieldsSupported -and (Get-WelaIisXffState $LogFile.CustomFields) -eq 'Missing') { $missing += 'X-Forwarded-For (custom field)' }
    if ($LogFile.logTargetW3C -and (ConvertTo-WelaIisFlagList $LogFile.logTargetW3C) -notcontains 'ETW') { $missing += 'logTargetW3C includes ETW' }
    return $missing
}

function Get-WelaIisDfirSiteLocal {
    # The missing settings that only the site itself can fix. Everything else comes from the
    # site defaults, so a site that inherits a setting keeps inheriting it. Never start a
    # custom field list on a site: it would replace the inherited entries, and IIS 10 (appcmd
    # and Microsoft.Web.Administration alike) writes an add for a site without a logFile
    # element into another site. Adding to a site's existing list works.
    param($LogFile, [string[]]$Explicit, $Defaults, [string[]]$Missing)
    $own = $LogFile.CustomFields.Count -gt 0 -and
        (ConvertTo-WelaIisCustomFieldText $LogFile.CustomFields) -cne (ConvertTo-WelaIisCustomFieldText $Defaults.CustomFields)
    @($Missing | Where-Object {
        if ($_ -eq 'X-Forwarded-For (custom field)') { $own }
        elseif ($_ -eq 'logTargetW3C includes ETW') { $Explicit -contains 'logTargetW3C' }
        else { $Explicit -contains 'logExtFileFlags' }
    })
}

function Read-WelaIisEventLog {
    param([string]$Name)
    try { $log = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new($Name) }
    catch {
        if ($_.Exception.GetBaseException() -is [Diagnostics.Eventing.Reader.EventLogNotFoundException]) { return [pscustomobject]@{ Name = $Name; Exists = $false; Enabled = $false; MaxSize = 0L } }
        throw
    }
    try { [pscustomobject]@{ Name = $Name; Exists = $true; Enabled = [bool]$log.IsEnabled; MaxSize = [long]$log.MaximumSizeInBytes } }
    finally { $log.Dispose() }
}

function ConvertTo-WelaIisEventLogText {
    param($State)
    "Enabled=$([bool]$State.Enabled);MaxSize=$([long]$State.MaxSize)"
}

function Test-WelaIisEventLogCompliant {
    param($State, $Definition)
    $State.Exists -and $State.Enabled -and [long]$State.MaxSize -ge [long]$Definition.MinSize
}

function Get-WelaIisEventLogScope {
    param($Definition, $State)
    $id = "Event log $($Definition.Name)"
    $minimum = "$([long]$Definition.MinSize / 1MB) MB"
    if (-not $State.Exists) {
        return [pscustomobject]@{ Id = $id; Kind = 'EventLog'; Definition = $Definition; Status = 'Unsupported'; Missing = @(); Diagnostic = 'This event log is not registered on this host. IIS 8.5 and later register it with the IIS role services.' }
    }
    $missing = @()
    if (-not $State.Enabled) { $missing += 'enabled' }
    if ([long]$State.MaxSize -lt [long]$Definition.MinSize) { $missing += "maximum size $minimum or more" }
    $now = "$(if ($State.Enabled) { 'enabled' } else { 'disabled' }), maximum size $([math]::Round([long]$State.MaxSize / 1MB, 1)) MB"
    # Never shrink a larger log. Before and After are the exact values backup and restore compare.
    $after = [pscustomobject]@{ Enabled = $true; MaxSize = [Math]::Max([long]$State.MaxSize, [long]$Definition.MinSize) }
    [pscustomobject]@{
        Id = $id; Kind = 'EventLog'; Definition = $Definition; Missing = $missing; Diagnostic = "now $now"
        Status = $(if ($missing.Count) { 'ChangeRequired' } else { 'AlreadyCompliant' })
        Before = ConvertTo-WelaIisEventLogText $State; After = ConvertTo-WelaIisEventLogText $after
    }
}

function Get-WelaIisDfirPlan {
    # Reuses the IIS logging state read for the W3C plan. Only the event logs are read here.
    param($W3c)
    $scopes = @()
    $state = $W3c.State
    $logFileScope = {
        param([string]$Id, [string]$Status, $Missing, [string]$Diagnostic, [string]$Site, $Local)
        $scope = [pscustomobject]@{ Id = $Id; Kind = 'LogFile'; Status = $Status; Missing = @($Missing); Diagnostic = $Diagnostic }
        if ($Site) {
            $scope | Add-Member -NotePropertyName Site -NotePropertyValue $Site
            $scope | Add-Member -NotePropertyName Local -NotePropertyValue @($Local)
        }
        $scope
    }
    $conflict = {
        param([string]$Id, $LogFile)
        $xff = Get-WelaIisXffState $LogFile.CustomFields
        if ($LogFile.CustomFieldsSupported -and $xff -like 'Conflict*') {
            [pscustomobject]@{ Id = "X-Forwarded-For in $Id"; Kind = 'Info'; Status = 'Blocked'; Missing = @('X-Forwarded-For (custom field)'); Diagnostic = $xff.Substring(10) }
        }
    }
    if (-not $state) {
        $scopes += [pscustomobject]@{ Id = 'Recommended W3C settings'; Kind = 'Info'; Status = 'Unknown'; Missing = @(); Diagnostic = "IIS logging could not be read: $($W3c.Diagnostic)" }
    } else {
        $mode = [string]$state.CentralLogFileMode
        if ($mode -eq 'CentralW3C') {
            $missing = @(Get-WelaIisDfirMissing $state.CentralW3C)
            $scopes += & $logFileScope 'Central W3C log' $(if ($missing.Count) { 'ChangeRequired' } else { 'AlreadyCompliant' }) $missing 'One central W3C log for all sites.'
            $scopes += [pscustomobject]@{ Id = 'X-Forwarded-For and the ETW copy'; Kind = 'Info'; Status = 'Unsupported'; Missing = @(); Diagnostic = 'Central W3C logs cannot include custom fields or write to ETW. Per-site logging (centralLogFileMode=Site) supports both. WELA does not change the logging mode.' }
        } elseif ($mode -eq 'Site') {
            $defaults = $state.SiteDefaults
            $missing = @(Get-WelaIisDfirMissing $defaults)
            $scopes += & $logFileScope 'Site defaults' $(if ($missing.Count) { 'ChangeRequired' } else { 'AlreadyCompliant' }) $missing 'Inherited by sites without their own values.'
            $scopes += @(& $conflict 'Site defaults' $defaults)
            foreach ($site in $state.Sites) {
                $missing = @(Get-WelaIisDfirMissing $site.LogFile)
                $local = @(Get-WelaIisDfirSiteLocal $site.LogFile $site.Explicit $defaults $missing)
                $status = if (-not $missing.Count) { 'AlreadyCompliant' } elseif (-not $local.Count) { 'FollowsSiteDefaults' } else { 'ChangeRequired' }
                $siteScope = & $logFileScope "Site '$($site.Name)'" $status $missing $(if ($local.Count) { "Own values for: $($local -join ', ')" } else { 'Follows the site defaults.' }) $site.Name $local
                # AppCmd returns the effective list. A non-empty list identical to
                # the defaults might belong to the site. Recheck after the defaults change.
                if ($site.LogFile.CustomFields.Count -and $missing -contains 'X-Forwarded-For (custom field)' -and
                    $local -notcontains 'X-Forwarded-For (custom field)') {
                    $siteScope | Add-Member -NotePropertyName RecheckXff -NotePropertyValue $true
                }
                $scopes += $siteScope
                if ((ConvertTo-WelaIisCustomFieldText $site.LogFile.CustomFields) -cne (ConvertTo-WelaIisCustomFieldText $defaults.CustomFields)) {
                    $scopes += @(& $conflict "Site '$($site.Name)'" $site.LogFile)
                }
            }
            $old = @()
            if (-not $defaults.CustomFieldsSupported) { $old += 'X-Forwarded-For (custom field)' }
            if (-not $defaults.logTargetW3C) { $old += 'logTargetW3C=ETW' }
            if ($old.Count) {
                $scopes += [pscustomobject]@{ Id = $old -join ' and '; Kind = 'Info'; Status = 'Unsupported'; Missing = @(); Diagnostic = 'IIS 8.5 or later is required.' }
            }
        } elseif ($mode -eq 'CentralBinary') {
            $scopes += [pscustomobject]@{ Id = 'Recommended W3C settings'; Kind = 'Info'; Status = 'Unsupported'; Missing = @(); Diagnostic = 'Central binary logging writes no W3C text logs (see IIS W3C logging).' }
        } else {
            $scopes += [pscustomobject]@{ Id = 'Recommended W3C settings'; Kind = 'Info'; Status = 'Unknown'; Missing = @(); Diagnostic = "Unknown centralLogFileMode '$mode'." }
        }
    }
    foreach ($definition in $script:WelaIisEventLogs) {
        try { $scopes += Get-WelaIisEventLogScope $definition (Read-WelaIisEventLog $definition.Name) }
        catch { $scopes += [pscustomobject]@{ Id = "Event log $($definition.Name)"; Kind = 'EventLog'; Definition = $definition; Status = 'Unknown'; Missing = @(); Diagnostic = "The event log settings could not be read: $_" } }
    }
    $status = if (@($scopes | Where-Object Status -eq 'Unknown').Count) { 'Unknown' } elseif (@($scopes | Where-Object Status -eq 'Blocked').Count) { 'Blocked' } else { 'Read' }
    [pscustomobject]@{ Status = $status; Scopes = $scopes; Diagnostic = "Recommended W3C fields: $($script:WelaIisDfirW3cFields -join ', '), plus X-Forwarded-For and the ETW copy where IIS supports them." }
}

function Get-WelaIisRuleReadiness {
    param($AuditPolicy, $Sacl, $W3c)
    foreach ($rule in $script:WelaIisRules) {
        $missing = @(); $state = $null
        if ($null -eq $AuditPolicy) {
            if ($Sacl.Status -eq 'NotInstalled') { $state = 'NotApplicable' }
            else { $missing += $Sacl.Diagnostic }
        } elseif ($rule.Needs -in @('FileSystem', 'Registry')) {
            if ($AuditPolicy.Error) { $missing += "Audit policy could not be read: $($AuditPolicy.Error)" }
            else {
                if ($AuditPolicy.Precedence.State -ne 'Enabled') { $missing += 'SCENoApplyLegacyAuditPolicy=1 (subcategory audit policy takes precedence)' }
                if (-not ($AuditPolicy.($rule.Needs) -band 1)) { $missing += "$(if ($rule.Needs -eq 'FileSystem') { 'File System' } else { 'Registry' }) success auditing" }
            }
            $targets = @($Sacl.Targets | Where-Object { $_.Rule -eq $rule.Id })
            if ($Sacl.Status -eq 'Unknown' -and -not @($Sacl.Targets).Count) { $missing += "SACL targets could not be listed: $($Sacl.Diagnostic)" }
            elseif (-not $targets.Count) { $state = 'NotApplicable'; $missing = @() }
            foreach ($target in $targets) { if ($target.Status -ne 'AlreadyCompliant') { $missing += "Audit entry on $($target.Display)$(switch ($target.Status) { 'Unknown' { ' (unreadable)' } 'NotLoaded' { ' (user profile not loaded)' } })" } }
        } else {
            if ($W3c.Status -eq 'NotInstalled') { $state = 'NotApplicable' }
            elseif ($W3c.Status -eq 'Unknown') { $missing += "IIS logging could not be read: $($W3c.Diagnostic)" }
            foreach ($scope in @($W3c.Scopes)) {
                if ($scope.Status -in @('AlreadyCompliant', 'FollowsSiteDefaults')) { continue }
                if ($scope.Status -in @('Blocked', 'Unknown')) { $missing += "$($scope.Id): $($scope.Diagnostic)"; continue }
                # A field this rule does not read is not reported against it; other settings always are.
                $relevant = @($scope.Missing | Where-Object { $script:WelaIisCentralW3cFields -notcontains $_ -or $rule.Fields -contains $_ })
                if ($relevant.Count) { $missing += "$($scope.Id): $($relevant -join ', ')" }
            }
        }
        if (-not $state) { $state = $(if ($missing.Count) { 'Missing' } else { 'Ready' }) }
        [pscustomobject]@{ Id = $rule.Id; Title = $rule.Title; Cve = $rule.Cve; Source = $rule.Source; State = $state; Missing = $missing }
    }
}

function Get-WelaIisAuditPlan {
    param($HostState = (Get-WelaIisHostState))
    if ($HostState.Status -eq 'Installed') {
        $policy = Get-WelaIisAuditPolicyState
        $sacl = Get-WelaIisSaclPlan
        $w3c = Get-WelaIisW3cPlan
        $dfir = Get-WelaIisDfirPlan $w3c
    } else {
        $policy = $null
        $sacl = [pscustomobject]@{ Status = $HostState.Status; Targets = @(); Diagnostic = $HostState.Diagnostic }
        $w3c = [pscustomobject]@{ Status = $HostState.Status; Scopes = @(); Diagnostic = $HostState.Diagnostic }
        $dfir = [pscustomobject]@{ Status = $HostState.Status; Scopes = @(); Diagnostic = $HostState.Diagnostic }
    }
    [pscustomobject]@{ HostState = $HostState; AuditPolicy = $policy; Sacl = $sacl; W3c = $w3c; Dfir = $dfir; Rules = @(Get-WelaIisRuleReadiness $policy $sacl $w3c) }
}

function Write-WelaIisLine {
    param([string]$Status, [string]$Text, [int]$Indent = 2)
    $color = switch ($Status) { 'OK' { 'Green' } 'READY' { 'Green' } 'MISSING' { 'Red' } 'N/A' { 'Gray' } 'FOLLOWS' { 'Gray' } 'UNSUPPORTED' { 'Gray' } default { 'DarkYellow' } }
    Write-Host "$(' ' * $Indent)[$Status] $Text" -ForegroundColor $color
}

function Write-WelaIisReport {
    param($Plan, [switch]$SummarizeApplications)
    if ($Plan.HostState.Status -ne 'Installed') {
        Write-WelaIisLine $(if ($Plan.HostState.Status -eq 'NotInstalled') { 'N/A' } else { 'UNKNOWN' }) $Plan.HostState.Diagnostic
        return
    }
    $maskText = { param($mask) switch ($mask) { 0 { 'No Auditing' } 1 { 'Success' } 2 { 'Failure' } 3 { 'Success and Failure' } default { 'Unknown' } } }
    Write-Host 'Audit policy:'
    $policy = $Plan.AuditPolicy
    if ($policy.Error) { Write-WelaIisLine 'UNKNOWN' "Audit policy could not be read: $($policy.Error)" }
    else {
        $p = $policy.Precedence
        Write-WelaIisLine $(switch ($p.State) { 'Enabled' { 'OK' } 'Unknown' { 'UNKNOWN' } default { 'MISSING' } }) "SCENoApplyLegacyAuditPolicy=1 (current: $(if ($p.State -eq 'NotConfigured') { 'not set' } else { "$($p.Type) $($p.Value)" }))"
        Write-WelaIisLine $(if ($policy.FileSystem -band 1) { 'OK' } else { 'MISSING' }) "File System success auditing (current: $(& $maskText $policy.FileSystem))"
        Write-WelaIisLine $(if ($policy.Registry -band 1) { 'OK' } else { 'MISSING' }) "Registry success auditing (current: $(& $maskText $policy.Registry))"
    }
    Write-Host ''
    Write-Host 'Audit entries (SACLs) for Everyone, success:'
    if ($Plan.Sacl.Status -eq 'NotInstalled') { Write-WelaIisLine 'N/A' $Plan.Sacl.Diagnostic }
    elseif (-not @($Plan.Sacl.Targets).Count) { Write-WelaIisLine $(if ($Plan.Sacl.Status -eq 'Unknown') { 'UNKNOWN' } else { 'N/A' }) $(if ($Plan.Sacl.Status -eq 'Unknown') { $Plan.Sacl.Diagnostic } else { 'No ASP.NET AutoGenKeys key or aspnet_webadmin default.aspx exists on this host.' }) }
    foreach ($row in @($Plan.Sacl.Targets)) {
        Write-WelaIisLine $(switch ($row.Status) { 'AlreadyCompliant' { 'OK' } 'ChangeRequired' { 'MISSING' } 'NotLoaded' { 'NOT LOADED' } default { 'UNKNOWN' } }) "$($row.Display) ($($row.Rights))"
        if ($row.Diagnostic) { Write-Host "      $($row.Diagnostic)" }
    }
    Write-Host ''
    Write-Host 'IIS W3C logging:'
    if ($Plan.W3c.Status -eq 'NotInstalled') { Write-WelaIisLine 'N/A' 'IIS is not installed.' }
    elseif (-not @($Plan.W3c.Scopes).Count) { Write-WelaIisLine 'UNKNOWN' "IIS logging could not be read: $($Plan.W3c.Diagnostic)" }
    $applications = 0
    $affected = 0
    foreach ($scope in @($Plan.W3c.Scopes)) {
        if ($SummarizeApplications -and $scope.App -and $scope.Status -in @('AlreadyCompliant', 'ChangeRequired')) {
            $applications++
            if ($scope.Status -eq 'ChangeRequired') { $affected++ }
            continue
        }
        switch ($scope.Status) {
            'AlreadyCompliant' { Write-WelaIisLine 'OK' $scope.Id }
            'FollowsSiteDefaults' { Write-WelaIisLine 'FOLLOWS' "$($scope.Id): uses the site defaults" }
            'ChangeRequired' { Write-WelaIisLine 'MISSING' "$($scope.Id): $(@($scope.Missing) -join ', ')" }
            default { Write-WelaIisLine $(if ($scope.Status -eq 'Blocked') { 'BLOCKED' } else { 'UNKNOWN' }) "$($scope.Id): $($scope.Diagnostic)" }
        }
    }
    if ($applications) {
        if ($affected) { Write-WelaIisLine 'MISSING' "Request logging needs attention for $affected of $applications IIS applications. Run Audit for the individual settings." }
        else { Write-WelaIisLine 'OK' "Request logging settings for all IIS applications ($applications)" }
    }
    Write-Host ''
    Write-Host 'Detection rules:'
    if (@($Plan.Sacl.Targets | Where-Object { $_.NativeName -like 'USERS\*' }).Count) {
        Write-Host '  Ready refers to logging prerequisites. Profile paths lack AutoGenKey, so rules requiring it in ObjectName miss these events.' -ForegroundColor DarkYellow
    }
    foreach ($rule in @($Plan.Rules)) {
        Write-WelaIisLine $(switch ($rule.State) { 'Ready' { 'READY' } 'NotApplicable' { 'N/A' } default { 'MISSING' } }) "$($rule.Title) ($($rule.Source), $($rule.Cve))"
        # In Configure the settings are already listed above. Do not repeat every
        # application under each rule. The final verification still lists failures.
        if ($SummarizeApplications) { continue }
        foreach ($item in @($rule.Missing)) { Write-Host "      - $item" -ForegroundColor DarkGray }
    }
    Write-Host ''
    Write-WelaIisDfirReport $Plan.Dfir
}

function Write-WelaIisDfirReport {
    # Kept apart from the rule prerequisites above: none of the detection rules read these.
    param($Dfir, [string]$Title = 'Recommended logging for investigations (DFIR):')
    Write-Host $Title
    if (-not @($Dfir.Scopes).Count) { Write-WelaIisLine 'UNKNOWN' "The recommended logging could not be read: $($Dfir.Diagnostic)" }
    foreach ($scope in @($Dfir.Scopes)) {
        switch ($scope.Status) {
            'AlreadyCompliant' { Write-WelaIisLine 'OK' $scope.Id }
            'FollowsSiteDefaults' {
                if ($scope.RecheckXff) { Write-WelaIisLine 'MISSING' "$($scope.Id): recheck X-Forwarded-For after the site defaults change" }
                else { Write-WelaIisLine 'FOLLOWS' "$($scope.Id): uses the site defaults" }
            }
            'ChangeRequired' {
                $text = "$($scope.Id): $(@($scope.Missing) -join ', ')"
                if ($scope.Kind -eq 'EventLog') { $text += " ($($scope.Diagnostic))" }
                Write-WelaIisLine 'MISSING' $text
            }
            'Unsupported' { Write-WelaIisLine 'UNSUPPORTED' "$($scope.Id): $($scope.Diagnostic)" }
            default { Write-WelaIisLine $(if ($scope.Status -eq 'Blocked') { 'BLOCKED' } else { 'UNKNOWN' }) "$($scope.Id): $($scope.Diagnostic)" }
        }
    }
    Write-Host ''
}

function Add-WelaIisResult {
    param($Results, [string]$Id, [string]$Status, [string]$Detail, [string]$Application)
    $Results.Add([pscustomobject]@{ Id = $Id; Status = $Status; Detail = $Detail; Application = $Application })
    if ($Application -and $Status -in @('Applied', 'AlreadyCompliant')) { return }
    $label = switch ($Status) { 'Applied' { 'OK' } 'AlreadyCompliant' { 'SKIPPED' } 'Blocked' { 'BLOCKED' } default { 'ERROR' } }
    $color = switch ($Status) { 'Applied' { 'Green' } 'AlreadyCompliant' { 'Yellow' } 'Blocked' { 'DarkYellow' } default { 'Red' } }
    Write-Host "[$label] $Id : $Detail" -ForegroundColor $color
}

function Set-WelaIisAuditPolicy {
    # With -Describe, returns the planned changes without making them.
    param($Plan, $Results, [switch]$Describe, $Backup)
    $policy = $Plan.AuditPolicy
    if ($policy.Error) {
        if (-not $Describe) { Add-WelaIisResult $Results 'Audit policy' 'Failed' "Audit policy could not be read: $($policy.Error)" }
        return
    }
    if ($policy.Precedence.State -eq 'Unknown') {
        # An unexpected value is left alone, and the subcategories are not changed because a
        # legacy category policy may still override them.
        if (-not $Describe) { Add-WelaIisResult $Results 'SCENoApplyLegacyAuditPolicy' 'Failed' "Unexpected value ($($policy.Precedence.Type) $($policy.Precedence.Value)) left unchanged; File System and Registry auditing were not changed." }
        return
    }
    if ($policy.Precedence.State -ne 'Enabled') {
        if ($Describe) { 'Set SCENoApplyLegacyAuditPolicy=1, so that legacy category audit policy cannot override subcategory policy' }
        else {
            try {
                $fresh = Get-WelaIisPrecedence
                if ($fresh.State -eq 'Unknown') { throw "it changed to an unexpected value ($($fresh.Type) $($fresh.Value))" }
                if ($fresh.State -eq 'Enabled') { Add-WelaIisResult $Results 'SCENoApplyLegacyAuditPolicy' 'AlreadyCompliant' 'Already 1' }
                else {
                    Start-WelaIisChange $Backup 'Precedence' $fresh.State
                    Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord -ErrorAction Stop
                    if ((Get-WelaIisPrecedence).State -ne 'Enabled') { throw 'the value did not read back as 1' }
                    Add-WelaIisResult $Results 'SCENoApplyLegacyAuditPolicy' 'Applied' "Set to 1 (was $(if ($fresh.State -eq 'NotConfigured') { 'not set' } else { $fresh.Value }))"
                }
            } catch {
                Add-WelaIisResult $Results 'SCENoApplyLegacyAuditPolicy' 'Failed' "$_; File System and Registry auditing were not changed."
                return
            }
        }
    }
    foreach ($subcategory in @(@{ Name = 'File System'; Guid = $script:WelaIisFileSystemGuid; Mask = $policy.FileSystem }, @{ Name = 'Registry'; Guid = $script:WelaIisRegistryGuid; Mask = $policy.Registry })) {
        if ($subcategory.Mask -band 1) { continue }
        if ($Describe) { "Enable $($subcategory.Name) success auditing (failure auditing is left as it is)"; continue }
        $id = "$($subcategory.Name) success auditing"
        try {
            $mask = Get-WelaIisAuditPolicyMask -Guid $subcategory.Guid
            if ($mask -band 1) { Add-WelaIisResult $Results $id 'AlreadyCompliant' 'Already enabled'; continue }
            # A policy refresh can change precedence during confirmation or between writes.
            if ((Get-WelaIisPrecedence).State -ne 'Enabled') {
                throw 'Audit precedence is no longer enabled.'
            }
            Start-WelaIisChange $Backup ($subcategory.Name -replace ' ', '') $mask
        } catch {
            Add-WelaIisResult $Results $id 'Failed' "Cannot verify audit policy. $_ Stopped before changing further subcategories."
            return
        }
        try {
            Invoke-WelaIisAuditpol -Guid $subcategory.Guid
            if (-not ((Get-WelaIisAuditPolicyMask -Guid $subcategory.Guid) -band 1)) { throw 'success auditing did not read back as enabled' }
            Add-WelaIisResult $Results $id 'Applied' 'Enabled'
        } catch { Add-WelaIisResult $Results $id 'Failed' "$_" }
    }
}

function Set-WelaIisSacls {
    param($Plan, $Results, [switch]$Describe, $Backup)
    $sacl = $Plan.Sacl
    if ($sacl.Status -eq 'Unknown' -and -not @($sacl.Targets).Count) {
        if (-not $Describe) { Add-WelaIisResult $Results 'Audit entries' 'Failed' "SACL targets could not be listed: $($sacl.Diagnostic)" }
        return
    }
    foreach ($row in @($sacl.Targets)) {
        if ($row.Status -eq 'AlreadyCompliant') { continue }
        if ($row.Status -ne 'ChangeRequired') {
            if (-not $Describe) { Add-WelaIisResult $Results $row.Display $(if ($row.Status -eq 'NotLoaded') { 'Blocked' } else { 'Failed' }) $row.Diagnostic }
            continue
        }
        if ($Describe) { "Add an Everyone success audit entry ($($row.Rights)) to $($row.Display)"; continue }
        try {
            $added = Add-WelaIisSaclAce $row $Backup
            if (-not (Test-WelaIisSaclCompliant @(Read-WelaIisSaclAces $row) $row)) { throw 'the audit entry did not read back' }
            if ($added) { Add-WelaIisResult $Results $row.Display 'Applied' "Everyone success audit entry added ($($row.Rights)); owner, DACL and existing audit entries are kept" }
            else { Add-WelaIisResult $Results $row.Display 'AlreadyCompliant' 'The audit entry is already present' }
        } catch { Add-WelaIisResult $Results $row.Display 'Failed' "$_" }
    }
}

function Get-WelaIisMergedFlags {
    param([string]$Current, [string[]]$Required)
    $flags = @(ConvertTo-WelaIisFlagList $Current)
    foreach ($field in $Required) { if ($flags -notcontains $field) { $flags += $field } }
    return ($flags -join ',')
}

function Get-WelaIisLogFileArguments {
    param([string]$Prefix, $LogFile)
    $arguments = @()
    if ([string]$LogFile.logFormat -ne 'W3C') { $arguments += "/$Prefix.logFormat:W3C" }
    if ([string]$LogFile.enabled -ne 'true') { $arguments += "/$Prefix.enabled:true" }
    if ($LogFile.logTargetW3C -and (ConvertTo-WelaIisFlagList $LogFile.logTargetW3C) -notcontains 'File') { $arguments += "/$Prefix.logTargetW3C:$(Get-WelaIisMergedFlags $LogFile.logTargetW3C @('File'))" }
    $merged = Get-WelaIisMergedFlags $LogFile.logExtFileFlags $LogFile.RequiredFields
    if ($merged -ne ((ConvertTo-WelaIisFlagList $LogFile.logExtFileFlags) -join ',')) { $arguments += "/$Prefix.logExtFileFlags:$merged" }
    return $arguments
}

function Get-WelaIisScopeState {
    # Recheck only this scope. A full inventory here would enumerate every application
    # again before and after each write.
    param($Scope)
    if ($Scope.PSObject.Properties['App']) {
        if ($Scope.App) {
            $apps = (Read-WelaIisAppcmdXml @('list', 'app', $Scope.App)).SelectNodes('//APP')
            $found = @($apps | Where-Object { $_.GetAttribute('APP.NAME') -ceq $Scope.App })
            if ($found.Count -ne 1) { throw "Application '$($Scope.App)' no longer exists or is not unique." }
        }
        return [pscustomobject]@{ HttpLogging = Read-WelaIisHttpLogging $Scope.App }
    }
    $current = Read-WelaIisCentralLog
    $expected = if ($Scope.Id -eq 'Central W3C log') { 'CentralW3C' } else { 'Site' }
    if ($current.Mode -ne $expected) { throw "centralLogFileMode changed to '$($current.Mode)'; run audit-iis again." }
    if ($expected -eq 'CentralW3C') { return [pscustomobject]@{ LogFile = $current.LogFile } }
    $defaults = Read-WelaIisSiteDefaults
    if ($Scope.Id -eq 'Site defaults') { return [pscustomobject]@{ LogFile = $defaults } }
    $site = @(Read-WelaIisSites $defaults $Scope.Site)
    if ($site.Count -ne 1) { throw "Site '$($Scope.Site)' no longer exists or is not unique." }
    return [pscustomobject]@{ LogFile = $site[0].LogFile; Explicit = $site[0].Explicit; Defaults = $defaults }
}

function Test-WelaIisScopeCompliant {
    param($State)
    if ($State.PSObject.Properties['HttpLogging']) { return (Test-WelaIisHttpLogging $State.HttpLogging) }
    return (@(Get-WelaIisLogFileMissing $State.LogFile).Count -eq 0)
}

function Get-WelaBackupDirectory {
    # ProgramData permits ordinary users to create subdirectories. Create with the
    # final ACL atomically and reject a pre-created directory we cannot trust.
    param([switch]$Create, [switch]$AllowMissing, [switch]$Sacl, [switch]$Baseline)
    $name = if ($Baseline) { 'WELA-Configure' } elseif ($Sacl) { 'WELA-SaclAuditing' } else { 'WELA-IisAuditing' }
    $path = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name
    $directory = [IO.DirectoryInfo]::new($path)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    if (-not $directory.Exists) {
        if ($AllowMissing -and -not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return }
        if (-not $Create) { throw "No WELA backup directory found at $path." }
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $directory.Create($acl) }
        else { [IO.FileSystemAclExtensions]::Create($directory, $acl) }
        $directory.Refresh()
    }
    $actual = Get-Acl -LiteralPath $path -ErrorAction Stop
    if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
        $actual.GetSecurityDescriptorSddlForm('Access') -cne $acl.GetSecurityDescriptorSddlForm('Access')) {
        throw "Unsafe backup directory $path. A local directory owned by Administrators with access restricted to SYSTEM and Administrators is required."
    }
    return $path
}

# configure-sacl can touch hundreds of targets. An offline profile may not be
# mounted until late in the run. Save and verify each preimage BEFORE its write,
# without serializing all earlier entries again or keeping all hives loaded.
function New-WelaSaclBackup {
    $id = 'WELA-SACL-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture) + '-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    [pscustomobject]@{
        Id = $id; File = $null; Count = 0; Failed = $false
        Skipped = [Collections.Generic.List[int]]::new()
        Latest = @{}
    }
}

function Read-WelaSaclRecord {
    param($File, [string]$Id, [int]$Index)
    $reader = [IO.BinaryReader]::new($File, [Text.Encoding]::UTF8, $true)
    try {
        $length = $reader.ReadInt32()
        # Two base64-encoded 64 KiB ACLs plus the path and metadata.
        if ($length -le 0 -or $length -gt 1MB -or $length -gt ($File.Length - $File.Position)) {
            throw 'Truncated or invalid SACL backup record.'
        }
        $bytes = $reader.ReadBytes($length)
        $entropy = [Text.Encoding]::UTF8.GetBytes("WELA.Sacl.v1.$Id.$Index")
        $plain = [Security.Cryptography.ProtectedData]::Unprotect($bytes, $entropy, 'LocalMachine')
        return [Text.Encoding]::UTF8.GetString($plain)
    } finally { $reader.Dispose() }
}

function Write-WelaSaclRecord {
    param($Journal, $Record)
    $ErrorActionPreference = 'Stop'
    if (-not $Journal -or $Journal.Failed) { throw 'A verified SACL backup is required before making changes.' }
    try {
        if (-not $Journal.File) {
            if ($Journal.Id -cnotmatch $script:WelaSaclBackupPattern) { throw 'Invalid SACL backup ID.' }
            Add-Type -AssemblyName System.Security
            $path = Join-Path (Get-WelaBackupDirectory -Sacl -Create) "$($Journal.Id).backup"
            $Journal.File = [IO.File]::Open($path, 'CreateNew', 'ReadWrite', 'None')
        }
        $file = $Journal.File
        $offset = $file.Length
        $json = ConvertTo-Json -InputObject $Record -Depth 6 -Compress
        $entropy = [Text.Encoding]::UTF8.GetBytes("WELA.Sacl.v1.$($Journal.Id).$($Journal.Count)")
        $bytes = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($json), $entropy, 'LocalMachine')
        $size = [BitConverter]::GetBytes([int]$bytes.Length)
        try {
            $file.Write($size, 0, $size.Length)
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
            $file.Position = $offset
            if ((Read-WelaSaclRecord $file $Journal.Id $Journal.Count) -cne $json) { throw 'SACL backup verification failed.' }
        } catch {
            # Preserve all previously verified records if the disk fills up.
            $file.SetLength($offset)
            throw
        }
        $Journal.Count++
    } catch {
        $Journal.Failed = $true
        throw "Could not secure SACL backup $($Journal.Id). No further settings will be changed. $_"
    }
}

function Complete-WelaSaclBackup {
    param($Journal)
    if (-not $Journal.File) { return }
    # A repeat run on a protected host can consist entirely of denied writes.
    # Discard only this run's empty journal, never an earlier restore point.
    if (-not $Journal.Failed -and $Journal.Count -eq $Journal.Skipped.Count) {
        $path = $Journal.File.Name
        $Journal.File.Dispose()
        [IO.File]::Delete($path)
        return
    }
    try {
        if (-not $Journal.Failed) {
            Write-WelaSaclRecord $Journal @{ Group = 'Complete'; Skipped = $Journal.Skipped.ToArray() }
        }
    } finally {
        $Journal.File.Dispose()
        if ($Journal.Count -gt $Journal.Skipped.Count) {
            if ($Journal.Failed) { Write-Host "[WARN] Incomplete backup: $($Journal.Id)" -ForegroundColor Yellow }
            else { Write-Host "[OK] Verified backup: $($Journal.Id)" -ForegroundColor Green }
            Write-Host "Restore with: .\WELA.ps1 configure-sacl -Action Restore -Backup $($Journal.Id)"
        }
    }
}

function Read-WelaSaclBackup {
    param([string]$Id)
    $ErrorActionPreference = 'Stop'
    if ($Id -cnotmatch $script:WelaSaclBackupPattern) { throw 'Invalid SACL backup ID.' }
    $path = Join-Path (Get-WelaBackupDirectory -Sacl) "$Id.backup"
    if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing a redirected backup at $path." }
    Add-Type -AssemblyName System.Security
    $file = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    $records = [Collections.Generic.List[object]]::new()
    $complete = $false
    try {
        while ($file.Position -lt $file.Length) {
            $record = ConvertFrom-Json -InputObject (Read-WelaSaclRecord $file $Id $records.Count)
            if ($record.Group -eq 'Complete') {
                if ($file.Position -ne $file.Length) { throw 'Unexpected data after SACL backup receipt.' }
                foreach ($index in $record.Skipped) { $records[$index] = $null }
                $complete = $true
            } elseif ($record.Group -in 'Provision','Sacl','AuditPolicy') { $records.Add($record) }
            else { throw 'Unrecognized SACL backup record.' }
        }
    } finally { $file.Dispose() }
    if (-not $records.Count) { throw 'Empty SACL backup.' }
    [pscustomobject]@{ Complete = $complete; Items = @($records | Where-Object { $_ }) }
}

# A service migration changes the parent and sometimes the same key twice.
# Compare the exact explicit ACEs, including their order. Never replay inherited
# entries from the backup over what Windows now inherits from the parent.
function Get-WelaExplicitSaclImage {
    param([string]$Image)
    if (-not $Image) { return '' }
    $acl = [Security.AccessControl.RawAcl]::new([Convert]::FromBase64String($Image), 0)
    for ($i = $acl.Count - 1; $i -ge 0; $i--) {
        if ([int]$acl[$i].AceFlags -band 0x10) { $acl.RemoveAce($i) }
    }
    if (-not $acl.Count) { return '' }
    return ConvertTo-WelaIisSaclImage $acl
}

function Merge-WelaSaclImage {
    param([string]$Original, $Current)
    $result = if ($Original) { ,([Security.AccessControl.RawAcl]::new([Convert]::FromBase64String($Original), 0)) }
    if ($null -ne $result) {
        for ($i = $result.Count - 1; $i -ge 0; $i--) {
            if ([int]$result[$i].AceFlags -band 0x10) { $result.RemoveAce($i) }
        }
    }
    foreach ($ace in $Current) {
        if (-not ([int]$ace.AceFlags -band 0x10)) { continue }
        if ($null -eq $result) { $result = [Security.AccessControl.RawAcl]::new($Current.Revision, 1) }
        $result.InsertAce($result.Count, $ace)
    }
    return ConvertTo-WelaIisSaclImage $result
}

# The same canonical ID is used for a loaded HKU hive and for a temporary
# reg.exe mount. Do not persist the random mount name or a profile's data.
function Set-WelaBackedUpSacl {
    param($Journal, $Target, $Change)
    $ErrorActionPreference = 'Stop'
    $key = $Target.NativeName
    if ($Target.ProfileSid) { $key = $key -replace '^USERS\\[^\\]+\\', "USERS\$($Target.ProfileSid)\" }
    $before = Get-WelaExplicitSaclImage $Change.Before
    $after = Get-WelaExplicitSaclImage $Change.After
    if ($Journal.Latest.ContainsKey($key) -and $Journal.Latest[$key] -cne $before) {
        throw "An audit entry changed during configuration on $key."
    }
    Write-WelaSaclRecord $Journal @{
        Group = 'Sacl'; Key = $key; Before = $Change.Before; After = $after
        ProfilePath = $Target.ProfilePath
    }
    $index = $Journal.Count - 1
    try {
        if ($Target.NativeType -eq 1 -and (Test-WelaLocalSaclPath $Target.NativeName) -ne [bool]($Target.Flags -band 3)) {
            throw "The target type changed on $key."
        }
        $current = ConvertTo-WelaIisSaclImage (Read-WelaIisRawSacl $Target)
        if ($current -cne $Change.Before) { throw "The SACL changed during configuration on $key. Review it and retry." }
    } catch {
        $Journal.Skipped.Add($index)
        throw
    }
    try { Set-WelaIisSaclImage $Target $Change.After }
    catch {
        # Exclude confirmed denials. For an ambiguous failure keep the
        # record so a partially applied change can still be recovered.
        $cause = $_.Exception.GetBaseException()
        if (($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -eq 5) -or
            $cause -is [UnauthorizedAccessException]) {
            $Journal.Skipped.Add($index)
            # Only a confirmed registry write denial is skippable. Read,
            # backup, file, and verification failures still propagate.
            if ($Target.NativeType -eq 4) { return 'Protected' }
        }
        throw
    }
    $Journal.Latest[$key] = $after
    $actual = ConvertTo-WelaIisSaclImage (Read-WelaIisRawSacl $Target)
    if ((Get-WelaExplicitSaclImage $actual) -cne $after) { throw "Audit entry did not read back on $key." }
}

function Set-WelaSaclPolicyMask {
    param([string]$Name, [int]$Mask)
    if (-not $script:WelaSaclWriteGuids.Contains($Name) -or $Mask -notin 0,1,2,3) { throw 'Invalid audit policy setting.' }
    $guid = $script:WelaSaclWriteGuids[$Name]
    $success = if ($Mask -band 1) { '/success:enable' } else { '/success:disable' }
    $failure = if ($Mask -band 2) { '/failure:enable' } else { '/failure:disable' }
    $output = & (Join-Path $env:SystemRoot 'System32\auditpol.exe') /set "/subcategory:{$guid}" $success $failure 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed ($LASTEXITCODE): $(@($output) -join ' ')" }
    if ((Get-WelaIisAuditPolicyMask $guid) -ne $Mask) { throw "Policy verification failed for $Name." }
}

function Enable-WelaSaclPolicies {
    param($Journal)
    Write-Host 'Enabling Object Access subcategories (File System, Registry, Handle Manipulation)...'
    foreach ($name in $script:WelaSaclWriteGuids.Keys) {
        $guid = $script:WelaSaclWriteGuids[$name]
        $mask = Get-WelaIisAuditPolicyMask $guid
        if ($mask -eq 3) { Write-Host "[SKIPPED] subcategory already enabled: $name"; continue }
        if ($mask -notin 0,1,2) { throw "Unknown audit policy for $name." }
        Write-WelaSaclRecord $Journal @{ Group = 'AuditPolicy'; Key = $name; Before = $mask; After = 3 }
        if ((Get-WelaIisAuditPolicyMask $guid) -ne $mask) {
            $Journal.Skipped.Add($Journal.Count - 1)
            throw "Audit policy changed for $name. Review it and retry."
        }
        Set-WelaSaclPolicyMask $name 3
        Write-Host "[OK] subcategory: $name" -ForegroundColor Green
    }
}

function Get-WelaSaclRestorePlan {
    param($Records, [string[]]$Control)
    # Multiple writes (for example service installation and migration) are
    # collapsed to the first original and last expected explicit ACL.
    $items = [ordered]@{}
    foreach ($row in $Records) {
        if ($row.Group -notin $Control) { continue }
        if ($row.Group -eq 'AuditPolicy') {
            if (-not $script:WelaSaclWriteGuids.Contains($row.Key) -or $row.Before -notin 0,1,2 -or $row.After -ne 3) {
                throw 'Invalid SACL audit policy backup entry.'
            }
            $prior = $row.Before
        } else {
            $prior = Get-WelaExplicitSaclImage $row.Before
        }
        if ($items.Contains($row.Key)) {
            $item = $items[$row.Key]
            if ($item.Group -ne $row.Group -or $item.After -cne $prior) { throw "Inconsistent SACL backup for $($row.Key)." }
            $item.After = $row.After
            continue
        }
        $items[$row.Key] = [pscustomobject]@{
            Key = $row.Key; Group = $row.Group; Before = $prior; Original = $row.Before; After = $row.After
            ProfilePath = $row.ProfilePath; Scope = $row.Group; UserProfile = $null; Target = $null; Pending = $false
            SkipReason = ''
        }
    }
    if (-not $items.Count) { throw 'This backup contains no restorable settings for the selected controls. Provisioned keys are retained.' }
    $objects = @($items.Values | Where-Object Group -eq 'Sacl')
    if ($objects.Count) {
        # Resolve the actual privileged targets from the local catalog, never
        # trust a stored path, native type or a temporary hive name as a target.
        $config = Read-WelaSaclCatalog
        $defs = @(Get-WelaSaclDefinitions $config -IncludeNoisy)
        if (-not $defs.Count) { throw 'No SACL targets were configured. Check the installed catalog or run update-rules.' }
        $profiles = @()
        if (@($objects | Where-Object ProfilePath).Count) { $profiles = @(Get-WelaUserProfiles) }
        foreach ($prof in (@($null) + $profiles)) {
            foreach ($target in (Get-WelaSaclObjects $defs $prof $prof.Sid)) {
                # Failed enumeration returns an unexpanded template. Do not
                # mistake all of its previously recorded children for removals.
                if ($target.Status -eq 'Unknown' -and $target.NativeName.Contains('\*\')) {
                    $pattern = '^' + [regex]::Escape($target.NativeName).Replace('\*', '[^\\]+') + '$'
                    if ($objects.Key -match $pattern) { throw "Cannot enumerate $($target.Display). $($target.Detail)" }
                }
                $item = $items[$target.NativeName]
                if (-not $item -or $item.Group -ne 'Sacl') { continue }
                if ($target.ProfilePath -ne $item.ProfilePath -or ($target.Status -and $target.Status -ne 'Absent')) {
                    throw "Cannot verify audit target $($item.Key). Check the profile path and permissions. $($target.Detail)"
                }
                if ($target.Status -eq 'Absent') { $item.SkipReason = 'target no longer present' }
                $item.Target = $target
                if ($prof -and $target.Kind -eq 'Registry') {
                    $item.UserProfile = $prof
                    $item.Scope = $prof.Sid
                }
            }
        }
        foreach ($item in $objects) {
            if (-not $item.Target) {
                $item.SkipReason = 'not listed in the current catalog, service list or user profiles. Review the original catalog if this target still exists'
            }
        }
    }
    # Restore objects before switching off any prerequisite audit policy.
    @($items.Values | Where-Object Group -eq 'Sacl') + @($items.Values | Where-Object Group -eq 'AuditPolicy')
}

function Get-WelaSaclRestoreState {
    param($Item, $Target)
    if ($Item.Group -eq 'AuditPolicy') {
        $current = Get-WelaIisAuditPolicyMask $script:WelaSaclWriteGuids[$Item.Key]
    } else {
        if ($Target.NativeType -eq 1 -and (Test-WelaLocalSaclPath $Target.NativeName) -ne [bool]($Target.Flags -band 3)) {
            throw "The target type changed on $($Item.Key)."
        }
        $acl = Read-WelaIisRawSacl $Target
        $current = Get-WelaExplicitSaclImage (ConvertTo-WelaIisSaclImage $acl)
    }
    if ($Item.Before -ceq $current) { return }
    if ($null -eq $current -or $Item.After -cne $current) {
        throw "Cannot verify $($Item.Key) against the post-change state. Review later changes before restoring. Use -Control to restore unaffected groups separately."
    }
    [pscustomobject]@{ CurrentAcl = $acl }
}

function Invoke-WelaSaclRestorePass {
    param($Items, [ValidateSet('Inspect','Recheck','Restore','Verify')]$Mode)
    # Only configure-sacl may load offline profiles. Hold one hive at a time
    # and release it even on a verification failure.
    $groups = @($Items | Where-Object { -not $_.SkipReason } | Group-Object Scope)
    foreach ($group in @($groups | Where-Object Name -ne 'AuditPolicy') + @($groups | Where-Object Name -eq 'AuditPolicy')) {
        $prof = $group.Group[0].UserProfile
        $root = $null
        if ($prof) {
            try { $root = Open-WelaSaclProfile $prof }
            catch {
                if ($Mode -ne 'Inspect' -or (Get-WelaSaclErrorState $_.Exception) -ne 'Absent') { throw }
                foreach ($item in $group.Group) { $item.SkipReason = 'profile hive no longer present' }
                continue
            }
        }
        $passFailed = $true
        try {
            foreach ($item in $group.Group) {
                $target = $item.Target
                if ($root) {
                    $target = $target.PSObject.Copy()
                    $target.NativeName = $item.Key -replace '^USERS\\[^\\]+\\', "USERS\$root\"
                }
                try { $state = Get-WelaSaclRestoreState $item $target }
                catch {
                    # A missing file or registry key has no SACL to restore.
                    # A disappearance after inspection is still a change of plan.
                    if ($Mode -ne 'Inspect' -or $item.Group -ne 'Sacl' -or
                        (Get-WelaSaclErrorState $_.Exception) -ne 'Absent') { throw }
                    $item.SkipReason = 'target no longer present'
                    continue
                }
                if ($Mode -eq 'Inspect') { $item.Pending = [bool]$state; continue }
                if ($Mode -eq 'Verify') {
                    if ($state) { throw "Final verification failed for $($item.Key)." }
                    continue
                }
                if ([bool]$state -ne $item.Pending) { throw "The restore plan changed for $($item.Key). Review it again." }
                if ($Mode -eq 'Recheck' -or -not $state) { continue }
                if ($item.Group -eq 'AuditPolicy') { Set-WelaSaclPolicyMask $item.Key $item.Before }
                else { Set-WelaIisSaclImage $target (Merge-WelaSaclImage $item.Original $state.CurrentAcl) }
                if (Get-WelaSaclRestoreState $item $target) { throw "Restore verification failed for $($item.Key)." }
                Write-Host "[OK] Restored $($item.Key)" -ForegroundColor Green
            }
            $passFailed = $false
        } finally {
            try { Close-WelaSaclProfile $root }
            catch {
                if (-not $passFailed) { throw }
                Write-Host "[ERROR] Profile $($prof.Sid): $_" -ForegroundColor Red
            }
        }
    }
}

function Restore-WelaSaclBackup {
    param([string]$Id, [string[]]$Control = @('AuditPolicy','Sacl'), [switch]$Auto)
    $ErrorActionPreference = 'Stop'
    $writing = $false
    try {
        $saved = Read-WelaSaclBackup $Id
        if (-not $saved.Complete) {
            Write-Host '[WARN] The run was interrupted. Review the recorded changes carefully.' -ForegroundColor Yellow
            if ($Auto) { throw 'An interrupted run requires interactive review.' }
        }
        $priv = Enable-WelaPrivilege
        if (-not $priv['SeSecurityPrivilege']) { throw 'SeSecurityPrivilege is required to restore auditing.' }
        $items = @(Get-WelaSaclRestorePlan $saved.Items $Control)
        Invoke-WelaSaclRestorePass $items Inspect
        $skipped = @($items | Where-Object SkipReason)
        foreach ($item in $skipped) {
            Write-Host "[SKIPPED] $($item.Key) : $($item.SkipReason)." -ForegroundColor DarkYellow
        }
        if ($skipped.Count) {
            Write-Host "[WARN] Skipped $($skipped.Count) target(s). The backup is retained." -ForegroundColor Yellow
            $items = @($items | Where-Object { -not $_.SkipReason })
        }
        if (-not $items.Count) { Write-Host 'No selected targets remain. Nothing to restore.'; return }
        $pending = @($items | Where-Object Pending)
        if (-not $pending.Count) { Write-Host "All checked settings already match $Id. Nothing to restore."; return }
        Write-Host "Restore from $Id on this computer:"
        foreach ($item in $pending) { Write-Host "  - $($item.Group) / $($item.Key)" }
        Write-Host '[WARN] Restoring previous settings may reduce audit coverage. Provisioned keys and their data are retained.' -ForegroundColor Yellow
        if (-not $Auto) {
            if ((Read-Host 'Restore these settings? (y/N)') -ne 'y') { Write-Host 'Restore cancelled. Nothing was changed.'; return }
            Invoke-WelaSaclRestorePass $items Recheck
        }
        $writing = $true
        Invoke-WelaSaclRestorePass $items Restore
        Invoke-WelaSaclRestorePass $items Verify
        if ($skipped.Count) { Write-Host '[OK] Verified the remaining settings against the backup.' -ForegroundColor Green }
        else { Write-Host '[OK] Verified the selected settings against the backup.' -ForegroundColor Green }
    } catch {
        $status = if ($writing) { 'Some settings may already have been restored. The backup is retained.' } else { 'Nothing was changed.' }
        throw "Restore failed. $_ $status"
    }
}

# Preserve the IIS file format and entropy. The baseline uses the same
# local protection with its own ID namespace, directory and DPAPI entropy.
function Write-WelaIisBackupFile {
    param([string]$Id, [ValidateSet('before','after')]$Stage, $Data)
    Write-WelaProtectedBackupFile $Id $Stage $Data
}

function Read-WelaIisBackupFile {
    param([string]$Id, [ValidateSet('before','after')]$Stage)
    Read-WelaProtectedBackupFile $Id $Stage
}

function Write-WelaProtectedBackupFile {
    # Separate, immutable files. A partial run must never overwrite its pre-change state.
    param([string]$Id, [ValidateSet('before','after')]$Stage, $Data, [switch]$Baseline)
    $ErrorActionPreference = 'Stop'
    $pattern = if ($Baseline) { $script:WelaConfigBackupPattern } else { $script:WelaIisBackupPattern }
    if ($Id -cnotmatch $pattern) { throw 'Invalid backup ID.' }
    $path = Join-Path (Get-WelaBackupDirectory -Baseline:$Baseline -Create) "$Id.$Stage"
    $json = ConvertTo-Json -InputObject $Data -Depth 8 -Compress
    $purpose = if ($Baseline) { 'configure' } else { 'iis-auditing' }
    $entropy = [Text.Encoding]::UTF8.GetBytes("WELA.$purpose.v1.$Id.$Stage")
    Add-Type -AssemblyName System.Security
    $bytes = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($json), $entropy, 'LocalMachine')
    # Publish only a verified complete file. A crash leaves at most an ignored
    # .pending file and cannot turn an interrupted run into a corrupt receipt.
    $temp = "$path.pending"
    $file = [IO.File]::Open($temp, 'CreateNew', 'Write', 'None')
    try {
        try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
        if ((Read-WelaProtectedBackupFile $Id $Stage -Baseline:$Baseline -VerifyPending) -cne $json) { throw "Backup verification failed for $path." }
        [IO.File]::Move($temp, $path)
    } catch {
        [IO.File]::Delete($temp)
        throw
    }
}

function Read-WelaProtectedBackupFile {
    param([string]$Id, [ValidateSet('before','after')]$Stage, [switch]$VerifyPending, [switch]$Baseline)
    $ErrorActionPreference = 'Stop'
    $pattern = if ($Baseline) { $script:WelaConfigBackupPattern } else { $script:WelaIisBackupPattern }
    if ($Id -cnotmatch $pattern) { throw 'Invalid backup ID.' }
    $path = Join-Path (Get-WelaBackupDirectory -Baseline:$Baseline) "$Id.$Stage"
    if ($VerifyPending) { $path += '.pending' }
    if ($Stage -eq 'after' -and -not (Test-Path -LiteralPath $path)) { return }
    if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing a redirected backup at $path." }
    $purpose = if ($Baseline) { 'configure' } else { 'iis-auditing' }
    $entropy = [Text.Encoding]::UTF8.GetBytes("WELA.$purpose.v1.$Id.$Stage")
    Add-Type -AssemblyName System.Security
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path), $entropy, 'LocalMachine')
    $json = [Text.Encoding]::UTF8.GetString($bytes)
    if ($VerifyPending) { return $json }
    return (ConvertFrom-Json -InputObject $json)
}

function Test-WelaIisLocalConfig {
    # AppCmd's local backup cannot guarantee coverage for shared or external sections.
    $config = Join-Path $env:SystemRoot 'System32\inetsrv\config'
    foreach ($name in @('redirection.config', 'applicationHost.config')) {
        $xml = [Xml.XmlDocument]::new()
        $xml.XmlResolver = $null
        $xml.Load((Join-Path $config $name))
        $redirect = $xml.SelectSingleNode('/configuration/configurationRedirection')
        if (($redirect -and $redirect.GetAttribute('enabled') -in @('true', '1')) -or
            $xml.SelectSingleNode('//system.applicationHost/sites[@configSource] | //system.applicationHost/log[@configSource] | //system.webServer/httpLogging[@configSource]')) {
            throw 'IIS uses shared configuration or external logging sections. A local AppCmd backup cannot cover these settings.'
        }
    }
}

function Get-WelaIisConfigFingerprint {
    # Compare every file in this AppCmd backup, including non-logging configuration
    # that a server-wide restore could overwrite.
    param([string]$Id, [switch]$Saved)
    $ErrorActionPreference = 'Stop'
    $root = Join-Path $env:SystemRoot 'System32\inetsrv'
    $directory = Join-Path $root "backup\$Id"
    if ([IO.File]::GetAttributes($directory) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected IIS backup directory.' }
    $names = @(Get-ChildItem -LiteralPath $directory -Force | Sort-Object Name | ForEach-Object {
        if ($_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unsupported IIS backup entry: $($_.Name)" }
        $_.Name
    })
    if ($names -notcontains 'applicationHost.config') { throw 'IIS backup lacks applicationHost.config.' }
    $hashes = foreach ($name in $names) {
        $folder = if ($Saved) { $directory } elseif ($name -in @('MetaBase.xml','MBSchema.xml')) { $root } else { Join-Path $root 'config' }
        $file = Join-Path $folder $name
        if ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing redirected IIS file $file." }
        "$name=$((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash)"
    }
    return ($hashes -join '|')
}

function New-WelaIisBackup {
    param($Plan, [string[]]$Control)
    $ErrorActionPreference = 'Stop'
    $id = 'WELA-' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture) + '-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $items = @()
    $policy = $Plan.AuditPolicy
    if ($Control -contains 'AuditPolicy' -and -not $policy.Error -and $policy.Precedence.State -ne 'Unknown') {
        $current = Get-WelaIisAuditPolicyState
        if ($current.Error -or $current.Precedence.State -ne $policy.Precedence.State -or
            $current.FileSystem -ne $policy.FileSystem -or $current.Registry -ne $policy.Registry) {
            throw 'Audit policy changed during confirmation or could not be read. Run audit-iis again.'
        }
        if ($policy.Precedence.State -ne 'Enabled') {
            $items += [pscustomobject]@{ Group = 'AuditPolicy'; Key = 'Precedence'; Before = $policy.Precedence.State; After = 'Enabled' }
        }
        foreach ($key in @('FileSystem', 'Registry')) {
            if (-not ($policy.$key -band 1)) {
                $items += [pscustomobject]@{ Group = 'AuditPolicy'; Key = $key; Before = $policy.$key; After = ($policy.$key -bor 1) }
            }
        }
    }
    if ($Control -contains 'Sacl') {
        $changes = @($Plan.Sacl.Targets | Where-Object Status -eq 'ChangeRequired')
        $profileChanges = @($changes | Where-Object NativeName -like 'USERS\*')
        if ($profileChanges.Count) {
            # A pool can change accounts while the operator reviews the plan.
            # Recheck all selected profiles once, before making any changes.
            $active = @(Get-WelaIisProfileAutoGenKeys | Where-Object Loaded -eq $true | ForEach-Object Sid)
            foreach ($target in $profileChanges) {
                if ($active -cnotcontains ($target.NativeName -split '\\')[1]) {
                    throw "Cannot confirm the planned IIS profile target $($target.Display). Run audit-iis again."
                }
            }
        }
        foreach ($target in $changes) {
            $change = Get-WelaIisSaclChange $target
            if ($change.Before -cne $change.After) {
                $items += [pscustomobject]@{ Group = 'Sacl'; Key = $target.NativeName; Before = $change.Before; After = $change.After }
            }
        }
    }
    if ($Control -contains 'DfirLogging') {
        foreach ($scope in @($Plan.Dfir.Scopes | Where-Object { $_.Kind -eq 'EventLog' -and $_.Status -eq 'ChangeRequired' })) {
            $current = ConvertTo-WelaIisEventLogText (Read-WelaIisEventLog $scope.Definition.Name)
            if ($current -cne $scope.Before) { throw "$($scope.Id) changed during confirmation. Run audit-iis again." }
            $items += [pscustomobject]@{ Group = 'DfirLogging'; Key = "EventLog:$($scope.Definition.Name)"; Before = $current; After = $scope.After }
        }
    }
    # One AppCmd backup covers both groups. Keep the original item format and
    # record which controls changed IIS in the post-change receipt.
    $iisChanges = ($Control -contains 'W3cLogging' -and @($Plan.W3c.Scopes | Where-Object Status -eq 'ChangeRequired').Count) -or
        ($Control -contains 'DfirLogging' -and @($Plan.Dfir.Scopes | Where-Object { $_.Kind -eq 'LogFile' -and $_.Status -eq 'ChangeRequired' }).Count)
    if ($iisChanges) {
        Test-WelaIisLocalConfig
        $null = Invoke-WelaIisAppcmd -Arguments @('add', 'backup', $id)
        $saved = Get-WelaIisConfigFingerprint $id -Saved
        if ($saved -cne (Get-WelaIisConfigFingerprint $id)) { throw "IIS backup $id differs from the active configuration." }
        $items += [pscustomobject]@{ Group = 'W3cLogging'; Key = 'IIS'; Before = $saved; After = $null }
        Write-Host "[OK] IIS configuration backup '$id' (IIS only: appcmd restore backup $id)" -ForegroundColor Green
        Write-Host '[WARN] Restoring the IIS backup stops IIS and reverts server-wide IIS configuration.' -ForegroundColor Yellow
    }
    $backup = [pscustomobject]@{ Id = $id; Items = $items; Started = @(); IisControls = @() }
    if ($items.Count) {
        Write-WelaIisBackupFile $id before $backup
        Write-Host "[OK] Verified backup: $id" -ForegroundColor Green
        Write-Host "Restore with: .\WELA.ps1 configure-iis -Action Restore -Backup $id"
    }
    return $backup
}

function Start-WelaIisChange {
    # Include a failed write in rollback even if it failed during readback. Exclude
    # changes made by someone else after confirmation and skipped by Configure.
    param($Backup, [string]$Key, $Current)
    $item = @($Backup.Items | Where-Object Key -CEQ $Key)
    if ($item.Count -ne 1 -or $item[0].Before -cne $Current) {
        throw "$Key changed since backup or has no verified backup. Run audit-iis again."
    }
    $Backup.Started += $Key
}

function Invoke-WelaIisConfigChange {
    param($Backup, [ValidateSet('W3cLogging','DfirLogging')][string]$Control, [string[]]$Arguments)
    # A planned write can be skipped, or AppCmd can fail before or after
    # changing IIS. Check the first effective change for each control.
    $track = $Backup.IisControls -notcontains $Control
    if ($track) {
        $before = Get-WelaIisConfigFingerprint $Backup.Id
        if ($Backup.Started -notcontains 'IIS') { Start-WelaIisChange $Backup 'IIS' $before }
    }
    try { $null = Invoke-WelaIisAppcmd -Arguments $Arguments }
    finally {
        if ($track -and (Get-WelaIisConfigFingerprint $Backup.Id) -cne $before) {
            $Backup.IisControls += $Control
        }
    }
}

function Complete-WelaIisBackup {
    param($Backup)
    if (-not $Backup.Items.Count) { return }
    $hash = if ($Backup.Started -contains 'IIS') { Get-WelaIisConfigFingerprint $Backup.Id }
    Write-WelaIisBackupFile $Backup.Id after ([pscustomobject]@{ Started = $Backup.Started; IisFingerprint = $hash; IisControls = $Backup.IisControls })
}

function Test-WelaIisRestoreRequired {
    # Accept only the original value or the value WELA wrote. Never pass a path,
    # native object type or audit-policy GUID from a file to a privileged writer.
    param($Item, [string]$Id)
    $current = switch ($Item.Group) {
        'AuditPolicy' {
            switch ($Item.Key) {
                'Precedence' { (Get-WelaIisPrecedence).State }
                'FileSystem' { Get-WelaIisAuditPolicyMask $script:WelaIisFileSystemGuid }
                'Registry'   { Get-WelaIisAuditPolicyMask $script:WelaIisRegistryGuid }
                default { throw 'Invalid audit policy backup entry.' }
            }
        }
        'Sacl' { (Get-WelaIisSaclChange $Item.Target).Before }
        'W3cLogging' {
            if ((Get-WelaIisConfigFingerprint $Id -Saved) -cne $Item.Before) { throw "The AppCmd backup $Id has changed." }
            Get-WelaIisConfigFingerprint $Id
        }
        'DfirLogging' {
            $state = Read-WelaIisEventLog (Get-WelaIisEventLogDefinition $Item.Key).Name
            if ($state.Exists) { ConvertTo-WelaIisEventLogText $state }
        }
        default { throw 'Invalid backup group.' }
    }
    if ($null -eq $current) { throw "Cannot read $($Item.Key)." }
    if ($Item.Before -ceq $current) { return $false }
    if ($null -eq $Item.After -or $Item.After -cne $current) {
        throw "Cannot verify $($Item.Key) against the post-change state. Review later changes before restoring. Use -Control to restore unaffected groups separately."
    }
    return $true
}

function Restore-WelaIisBackup {
    param([string]$Id, [string[]]$Control, [switch]$Auto)
    $ErrorActionPreference = 'Stop'
    $writes = 0
    try {
        $backup = Read-WelaIisBackupFile $Id before
        $receipt = Read-WelaIisBackupFile $Id after
        if ($backup.Id -cne $Id -or -not $backup.Items.Count) { throw 'Invalid backup.' }
        if (-not $receipt) {
            Write-Host '[WARN] The run was interrupted. Only Windows settings matching the original plan can be reverted. Review the AppCmd backup separately.' -ForegroundColor Yellow
            if ($Auto) { throw 'An interrupted run requires interactive review.' }
        }
        # Backups predating DfirLogging only ever changed IIS through W3cLogging.
        # Restoring the event channels alone must never select an unrelated IIS restart.
        $iisControls = @('W3cLogging')
        if ($receipt -and $receipt.PSObject.Properties['IisControls']) { $iisControls = @($receipt.IisControls) }
        $selectIis = @($iisControls | Where-Object { $Control -contains $_ }).Count -gt 0
        $items = @($backup.Items | Where-Object {
            $selected = if ($_.Group -eq 'W3cLogging') { $selectIis } else { $Control -contains $_.Group }
            (-not $Control.Count -or $selected) -and (-not $receipt -or $receipt.Started -ccontains $_.Key)
        })
        if (-not $items.Count) { throw 'This backup contains no attempted changes for the selected controls.' }
        if (@($items | Where-Object Group -eq 'Sacl').Count) {
            $privilege = Enable-WelaPrivilege -Privileges @('SeSecurityPrivilege')
            if (-not $privilege['SeSecurityPrivilege']) { throw 'SeSecurityPrivilege is required to restore the audit entries.' }
            $targets = @(Get-WelaIisSaclTargets -RestoreKeys @($items | Where-Object Group -eq 'Sacl' | ForEach-Object Key))
        }
        # Restore IIS first and policy precedence last. Audit entries in application pool
        # profiles go before IIS: AppCmd restarts IIS, which unloads those profiles. Check every
        # selected item before changing any.
        [array]::Reverse($items)
        $items = @(@($items | Where-Object { $_.Group -eq 'Sacl' -and $_.Key -like 'USERS\*' }) +
            @($items | Where-Object { $_.Group -ne 'Sacl' -or $_.Key -notlike 'USERS\*' }))
        $pending = @(foreach ($item in $items) {
            if ($item.Group -eq 'Sacl') {
                $match = @($targets | Where-Object NativeName -CEQ $item.Key)
                if ($item.Key -like 'USERS\*' -and ($match.Count -ne 1 -or $match[0].Loaded -eq $false)) {
                    throw "The user profile that holds $($item.Key) is not loaded or the backup target is invalid. Request a page from its application pool so that IIS loads the profile, then run Restore again. To restore the other groups first, use -Control."
                }
                if ($match.Count -ne 1) { throw "Missing or ambiguous audit target: $($item.Key)" }
                $item | Add-Member -NotePropertyName Target -NotePropertyValue $match[0]
            } elseif ($item.Group -eq 'W3cLogging') {
                $item.After = $receipt.IisFingerprint
            }
            if (Test-WelaIisRestoreRequired $item $Id) { $item }
        })
        if (-not $pending.Count) {
            Write-Host "The selected settings already match $Id. Nothing to restore."
            return $true
        }
        Write-Host "Restore from $Id on this computer:"
        foreach ($item in $pending) {
            $group = if ($item.Group -eq 'W3cLogging') { $iisControls -join ' + ' } else { $item.Group }
            Write-Host "  - $group / $($item.Key)"
        }
        if (@($pending | Where-Object Group -eq 'W3cLogging').Count) {
            Write-Host '[WARN] AppCmd restore stops IIS and reverts the server-wide IIS configuration. Schedule a maintenance window.' -ForegroundColor Yellow
        }
        Write-Host '[WARN] Restoring previous settings may reduce audit coverage.' -ForegroundColor Yellow
        if (-not $Auto) {
            if ((Read-Host 'Restore these settings? (y/N)') -ne 'y') {
                Write-Host 'Restore cancelled. Nothing was changed.'
                return $true
            }
            # Consent may take minutes. Check the entire plan again before even
            # the first write, especially before the disruptive IIS restore.
            foreach ($item in $items) {
                if ((Test-WelaIisRestoreRequired $item $Id) -ne ($pending -contains $item)) {
                    throw 'The restore plan changed during confirmation. Review it again.'
                }
            }
        }
        foreach ($item in $pending) {
            if (-not (Test-WelaIisRestoreRequired $item $Id)) { continue }
            $writes++
            switch ($item.Group) {
                'W3cLogging' { $null = Invoke-WelaIisAppcmd -Arguments @('restore', 'backup', $Id) }
                'DfirLogging' { Set-WelaIisEventLogText (Get-WelaIisEventLogDefinition $item.Key).Name $item.Before $item.After }
                'Sacl' { Set-WelaIisSaclImage $item.Target $item.Before }
                'AuditPolicy' {
                    switch ($item.Key) {
                        'FileSystem' { Invoke-WelaIisAuditpol $script:WelaIisFileSystemGuid -DisableSuccess }
                        'Registry'   { Invoke-WelaIisAuditpol $script:WelaIisRegistryGuid -DisableSuccess }
                        'Precedence' {
                            $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
                            if ($item.Before -eq 'NotConfigured') {
                                Remove-ItemProperty -LiteralPath $key -Name SCENoApplyLegacyAuditPolicy -ErrorAction Stop
                            } elseif ($item.Before -eq 'Disabled') {
                                Set-ItemProperty -LiteralPath $key -Name SCENoApplyLegacyAuditPolicy -Value 0 -Type DWord -ErrorAction Stop
                            } else { throw 'Invalid prior audit precedence.' }
                        }
                    }
                }
            }
            if (Test-WelaIisRestoreRequired $item $Id) { throw "Restore verification failed for $($item.Key)." }
            Write-Host "[OK] Restored $($item.Key)" -ForegroundColor Green
        }
        foreach ($item in $items) {
            # An application pool profile can unload when AppCmd restarts IIS. Its audit entry
            # was verified before that.
            try { $required = Test-WelaIisRestoreRequired $item $Id }
            catch {
                if ($item.Key -like 'USERS\*' -and -not (Test-WelaIisProfileLoaded $item.Key)) { continue }
                throw
            }
            if ($required) { throw "Final verification failed for $($item.Key)." }
        }
        Write-Host '[OK] Verified the selected settings against the backup.' -ForegroundColor Green
        return $true
    } catch {
        $status = if ($writes) { 'Some settings may already have been restored. The backup is retained.' } else { 'Nothing was changed.' }
        Write-Host "[ERROR] Restore failed. $_ $status" -ForegroundColor Red
        return $false
    }
}

function Set-WelaIisW3cLogging {
    param($Plan, $Results, [switch]$Describe, $Backup)
    $w3c = $Plan.W3c
    if ($w3c.Status -eq 'NotInstalled') { return }
    if (-not @($w3c.Scopes).Count) {
        if (-not $Describe) { Add-WelaIisResult $Results 'IIS logging' 'Failed' "IIS logging could not be read: $($w3c.Diagnostic)" }
        return
    }
    foreach ($scope in @($w3c.Scopes)) {
        if ($scope.Status -in @('AlreadyCompliant', 'FollowsSiteDefaults')) { continue }
        if ($scope.Status -ne 'ChangeRequired') {
            if (-not $Describe) { Add-WelaIisResult $Results $scope.Id $(if ($scope.Status -eq 'Blocked') { 'Blocked' } else { 'Failed' }) $scope.Diagnostic }
            continue
        }
        if ($Describe) {
            # Application settings are conditional on their parents and are grouped in the preview.
            if ($scope.App) { continue }
            if ($scope.PSObject.Properties['App']) { "IIS $($scope.Id): set dontLog=false, selectiveLogging=LogAll" }
            else { "IIS $($scope.Id): $(@($scope.Missing) -join ', ') (other log fields are kept)" }
            continue
        }
        try {
            $fresh = Get-WelaIisScopeState $scope
            if (Test-WelaIisScopeCompliant $fresh) { Add-WelaIisResult $Results $scope.Id 'AlreadyCompliant' 'Already configured' -Application $scope.App; continue }
            if ($scope.Id -eq 'Central W3C log') {
                $arguments = @('set', 'config', '-section:system.applicationHost/log') + @(Get-WelaIisLogFileArguments 'centralW3CLogFile' $fresh.LogFile) + '/commit:apphost'
            } elseif ($scope.Id -eq 'Site defaults') {
                $arguments = @('set', 'config', '-section:system.applicationHost/sites') + @(Get-WelaIisLogFileArguments 'siteDefaults.logFile' $fresh.LogFile) + '/commit:apphost'
            } elseif ($scope.PSObject.Properties['Site']) {
                $arguments = @('set', 'site', $scope.Site) + @(Get-WelaIisLogFileArguments 'logFile' $fresh.LogFile)
            } else {
                $arguments = @('set', 'config')
                if ($scope.App) { $arguments += $scope.App }
                $arguments += @('-section:system.webServer/httpLogging', '/dontLog:false', '/selectiveLogging:LogAll', '/commit:apphost')
            }
            Invoke-WelaIisConfigChange $Backup 'W3cLogging' $arguments
            if (-not (Test-WelaIisScopeCompliant (Get-WelaIisScopeState $scope))) { throw 'the settings did not read back' }
            Add-WelaIisResult $Results $scope.Id 'Applied' "appcmd $($arguments -join ' ')" -Application $scope.App
        } catch { Add-WelaIisResult $Results $scope.Id 'Failed' "$_" -Application $scope.App }
    }
}

function Invoke-WelaIisWevtutil {
    param([string[]]$Arguments)
    # Windows PowerShell 5.1 turns redirected native stderr into a terminating error under Stop.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = $null
    $output = & (Join-Path $env:SystemRoot 'System32\wevtutil.exe') @Arguments 2>&1
    $code = $global:LASTEXITCODE
    if ($code -ne 0) { throw "wevtutil $($Arguments -join ' ') failed ($code): $(@($output) -join ' ')" }
}

function Get-WelaIisEventLogDefinition {
    # Backup files never choose the channel. Accept only the logs WELA manages.
    param([string]$Key)
    $definition = @($script:WelaIisEventLogs | Where-Object { "EventLog:$($_.Name)" -ceq $Key })
    if ($definition.Count -ne 1) { throw 'Invalid event log backup entry.' }
    return $definition[0]
}

function Set-WelaIisEventLogText {
    # Keep the two properties in a single channel update. Separate sl calls could
    # leave a half-configured log matching neither side of the restore check.
    param([string]$Name, [string]$Text, [string]$Expected)
    if ($Text -cnotmatch '\AEnabled=(True|False);MaxSize=([1-9][0-9]{0,18})\z') { throw "Invalid event log state for $Name." }
    $enabled = $Matches[1] -eq 'True'
    $size = [long]$Matches[2]
    $current = Read-WelaIisEventLog $Name
    if (-not $current.Exists) { throw "$Name is not registered." }
    $actual = ConvertTo-WelaIisEventLogText $current
    if ($actual -ceq $Text) { return }
    if ($actual -cne $Expected) { throw "$Name changed before the write. Review the current settings." }
    $arguments = @('sl', $Name)
    if ([long]$current.MaxSize -ne $size) { $arguments += "/ms:$size" }
    if ($enabled -ne $current.Enabled) { $arguments += "/e:$($enabled.ToString().ToLowerInvariant())" }
    Invoke-WelaIisWevtutil -Arguments $arguments
    if ((ConvertTo-WelaIisEventLogText (Read-WelaIisEventLog $Name)) -cne $Text) { throw "$Name did not read back as $Text." }
}

function Get-WelaIisDfirArguments {
    # Adds only what is missing. Existing fields keep their order and existing custom fields
    # are kept. For a site, only settings it stores itself are written.
    param([string]$Prefix, $LogFile, [string[]]$Missing)
    $arguments = @()
    if (@($Missing | Where-Object { $script:WelaIisDfirW3cFields -contains $_ }).Count) {
        $arguments += "/$Prefix.logExtFileFlags:$(Get-WelaIisMergedFlags $LogFile.logExtFileFlags $script:WelaIisDfirW3cFields)"
    }
    if ($Missing -contains 'logTargetW3C includes ETW') { $arguments += "/$Prefix.logTargetW3C:$(Get-WelaIisMergedFlags $LogFile.logTargetW3C @('ETW'))" }
    if ($Missing -contains 'X-Forwarded-For (custom field)') { $arguments += "/+$Prefix.$($script:WelaIisXffArgument)" }
    return $arguments
}

function Set-WelaIisDfirLogging {
    param($Plan, $Results, [switch]$Describe, $Backup)
    $dfir = $Plan.Dfir
    if ($dfir.Status -eq 'NotInstalled') { return }
    $recheck = @($dfir.Scopes | Where-Object { $_.RecheckXff }).Count
    if ($Describe -and $recheck) {
        "Recheck $recheck site(s) after updating the defaults. Add X-Forwarded-For only to existing site lists that still lack it."
    }
    $needsXff = @{}
    foreach ($scope in @($dfir.Scopes)) {
        # Unsupported settings are listed in the report and are not errors.
        if ($scope.Status -in @('AlreadyCompliant', 'Unsupported')) { continue }
        $label = if ($scope.Kind -eq 'LogFile') { "$($scope.Id) (recommended fields)" } else { $scope.Id }
        if ($scope.Status -eq 'FollowsSiteDefaults') {
            if (-not $scope.RecheckXff -or -not $needsXff.ContainsKey($scope.Site)) { continue }
        } elseif ($scope.Status -ne 'ChangeRequired') {
            if (-not $Describe) { Add-WelaIisResult $Results $label $(if ($scope.Status -eq 'Blocked') { 'Blocked' } else { 'Failed' }) $scope.Diagnostic }
            continue
        }
        if ($Describe) {
            if ($scope.Kind -eq 'EventLog') {
                $steps = @()
                if ($scope.Missing -contains 'enabled') { $steps += 'enable' }
                if (@($scope.Missing -like 'maximum size*').Count) { $steps += "raise the maximum size to $([long]$scope.Definition.MinSize / 1MB) MB" }
                "$($scope.Id): $($steps -join ', ') ($($scope.Diagnostic))"
            }
            elseif ($scope.PSObject.Properties['Local']) { "IIS $($scope.Id): add $(@($scope.Local) -join ', ') to its own settings (other log fields and custom fields are kept)" }
            else { "IIS $($scope.Id): add $(@($scope.Missing) -join ', ') (other log fields and custom fields are kept)" }
            continue
        }
        try {
            if ($scope.Kind -eq 'EventLog') {
                $name = $scope.Definition.Name
                $state = Read-WelaIisEventLog $name
                if (Test-WelaIisEventLogCompliant $state $scope.Definition) { Add-WelaIisResult $Results $label 'AlreadyCompliant' 'Already configured'; continue }
                Start-WelaIisChange $Backup "EventLog:$name" (ConvertTo-WelaIisEventLogText $state)
                Set-WelaIisEventLogText $name $scope.After $scope.Before
                Add-WelaIisResult $Results $label 'Applied' "Enabled, maximum size $([long]($scope.After -replace '^.*MaxSize=', '') / 1MB) MB (wevtutil sl)"
                continue
            }
            $fresh = Get-WelaIisScopeState $scope
            $missing = @(Get-WelaIisDfirMissing $fresh.LogFile)
            if (-not $missing.Count) { Add-WelaIisResult $Results $label 'AlreadyCompliant' 'Already configured'; continue }
            if ($scope.Id -eq 'Central W3C log') {
                $arguments = @('set', 'config', '-section:system.applicationHost/log') + @(Get-WelaIisDfirArguments 'centralW3CLogFile' $fresh.LogFile $missing) + '/commit:apphost'
            } elseif ($scope.Id -eq 'Site defaults') {
                $arguments = @('set', 'config', '-section:system.applicationHost/sites') + @(Get-WelaIisDfirArguments 'siteDefaults.logFile' $fresh.LogFile $missing) + '/commit:apphost'
            } else {
                $local = @(Get-WelaIisDfirSiteLocal $fresh.LogFile $fresh.Explicit $fresh.Defaults $missing)
                if (-not $local.Count) { throw "The site follows the site defaults, which still lack: $($missing -join ', ')" }
                $arguments = @('set', 'site', $scope.Site) + @(Get-WelaIisDfirArguments 'logFile' $fresh.LogFile $local)
            }
            Invoke-WelaIisConfigChange $Backup 'DfirLogging' $arguments
            $updated = (Get-WelaIisScopeState $scope).LogFile
            if (@(Get-WelaIisDfirMissing $updated).Count) { throw 'the settings did not read back' }
            if ($scope.Id -eq 'Site defaults' -and $recheck) {
                # Read all sites once. Only a site still missing the header needs
                # an individual check before writing to its own non-empty list.
                foreach ($site in (Read-WelaIisSites $updated)) {
                    if ($site.LogFile.CustomFields.Count -and (Get-WelaIisXffState $site.LogFile.CustomFields) -eq 'Missing') {
                        $needsXff[$site.Name] = $true
                    }
                }
            }
            Add-WelaIisResult $Results $label 'Applied' "appcmd $($arguments -join ' ')"
        } catch { Add-WelaIisResult $Results $label 'Failed' "$_" }
    }
}

function Write-WelaIisApplicationSummary {
    param($Results)
    $rechecked = @($Results | Where-Object { $_.Application })
    if (-not $rechecked.Count) { return }
    # A successful recheck needs no local edit, regardless of whether inheritance
    # or a concurrent administrator corrected the setting.
    $unchanged = @($rechecked | Where-Object Status -eq 'AlreadyCompliant').Count
    $corrected = @($rechecked | Where-Object Status -eq 'Applied').Count
    $failed = @($rechecked | Where-Object Status -eq 'Failed').Count
    Write-Host ''
    Write-Host 'Application request logging:'
    Write-Host "  Applications checked: $($rechecked.Count)"
    Write-Host "  No local change needed: $unchanged"
    Write-Host "  Application overrides corrected: $corrected"
    Write-Host "  Failed: $failed" -ForegroundColor $(if ($failed) { 'Red' } else { 'Green' })
}

function Test-WelaIisControlComplete {
    # A later write or a policy refresh can undo a successful readback. Check the
    # final inventory against the selected groups only, including newly seen scopes.
    param($Plan, [string]$Control)
    if ($Plan.HostState.Status -ne 'Installed') { return $false }
    switch ($Control) {
        'AuditPolicy' {
            $policy = $Plan.AuditPolicy
            return (-not $policy.Error -and $policy.Precedence.State -eq 'Enabled' -and
                ($policy.FileSystem -band 1) -and ($policy.Registry -band 1))
        }
        'Sacl' {
            return ($Plan.Sacl.Status -eq 'Read' -and
                -not @($Plan.Sacl.Targets | Where-Object { $_.Status -ne 'AlreadyCompliant' }).Count)
        }
        'W3cLogging' {
            return ($Plan.W3c.Status -eq 'Read' -and
                -not @($Plan.W3c.Scopes | Where-Object { $_.Status -ne 'AlreadyCompliant' }).Count)
        }
        'DfirLogging' {
            return ($Plan.Dfir.Status -eq 'Read' -and
                -not @($Plan.Dfir.Scopes | Where-Object { $_.Status -notin @('AlreadyCompliant', 'Unsupported') }).Count)
        }
    }
    return $false
}

function Invoke-WelaIisAuditing {
    # Returns a summary object; Errors is non-zero when a state is unknown or a change failed.
    param([ValidateSet('Audit', 'Configure')][string]$Action = 'Audit',
          [ValidateSet('AuditPolicy', 'Sacl', 'W3cLogging', 'DfirLogging')][string[]]$Control = @('AuditPolicy', 'Sacl', 'W3cLogging', 'DfirLogging'),
          [switch]$Auto)
    Write-Host 'Checking the logging needed by the NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705) detections'
    Write-Host 'and the logging recommended for investigating an IIS server...'
    Write-Host ''
    $hostState = Get-WelaIisHostState
    if ($hostState.Status -eq 'Installed') {
        $priv = Enable-WelaPrivilege -Privileges @('SeSecurityPrivilege')
        if (-not $priv['SeSecurityPrivilege']) { Write-Host '[WARN] SeSecurityPrivilege could not be enabled, so audit entries (SACLs) cannot be read or written.' -ForegroundColor DarkYellow }
    }
    $plan = Get-WelaIisAuditPlan $hostState
    Write-WelaIisReport $plan -SummarizeApplications:($Action -eq 'Configure' -and $Control -contains 'W3cLogging')
    if ($hostState.Status -ne 'Installed') {
        return [pscustomobject]@{ Action = $Action; Plan = $plan; Results = @(); Errors = [int]($hostState.Status -eq 'Unknown'); Rules = $plan.Rules }
    }
    if ($Action -eq 'Audit') {
        $incomplete = $plan.AuditPolicy.Error -or $plan.AuditPolicy.Precedence.State -eq 'Unknown' -or
            $plan.Sacl.Status -eq 'Unknown' -or $plan.W3c.Status -ne 'Read' -or $plan.Dfir.Status -ne 'Read'
        return [pscustomobject]@{ Action = 'Audit'; Plan = $plan; Results = @(); Errors = [int]$incomplete; Rules = $plan.Rules }
    }

    $results = New-Object System.Collections.Generic.List[object]
    $backup = $null
    $pending = @()
    if ($Control -contains 'AuditPolicy') { $pending += @(Set-WelaIisAuditPolicy $plan $results -Describe) }
    if ($Control -contains 'Sacl') { $pending += @(Set-WelaIisSacls $plan $results -Describe) }
    $windowsChanges = $pending.Count
    $appCount = 0
    if ($Control -contains 'W3cLogging') {
        $pending += @(Set-WelaIisW3cLogging $plan $results -Describe)
        $appCount = @($plan.W3c.Scopes | Where-Object { $_.App -and $_.Status -eq 'ChangeRequired' }).Count
    }
    $w3cChanges = $pending.Count - $windowsChanges
    $dfirChanges = 0
    if ($Control -contains 'DfirLogging') {
        $dfirPending = @(Set-WelaIisDfirLogging $plan $results -Describe)
        $dfirChanges = $dfirPending.Count
        $pending += $dfirPending
    }
    # Application overrides can be the only work. They still require confirmation
    # and a full final audit, even when there are no server-level changes.
    $hasChanges = $pending.Count -gt 0 -or $appCount -gt 0
    if ($hasChanges) {
        if ($pending.Count) {
            Write-Host 'Planned changes:'
            foreach ($item in $pending) { Write-Host "  - $item" }
            Write-Host ''
        }
        if ($appCount) {
            Write-Host $(if ($pending.Count) { 'Additional verification:' } else { 'Planned changes:' })
            Write-Host "  - Recheck application request logging ($appCount affected) after any parent changes."
            Write-Host '  - Set dontLog=false and selectiveLogging=LogAll only where still needed.'
            Write-Host ''
        }
        if ($windowsChanges) {
            Write-Host '[WARN] Windows auditing can increase Security log volume.' -ForegroundColor Yellow
        }
        if ($appCount -or $w3cChanges) {
            Write-Host '[WARN] IIS logs can grow and may contain sensitive URL query parameters.' -ForegroundColor Yellow
        }
        if ($dfirChanges) {
            Write-Host '[WARN] The recommended fields add client addresses (X-Forwarded-For), referring pages and host names to the IIS logs, and each IIS event log can grow to its maximum size.' -ForegroundColor Yellow
        }
        Write-Host ''
        if (-not $Auto) {
            $response = Read-Host 'Apply changes? (Y/n)'
            if ($response -notin @('', 'Y', 'y')) {
                Write-Host 'Aborted. Nothing was changed.' -ForegroundColor Yellow
                return [pscustomobject]@{ Action = 'Configure'; Plan = $plan; Results = @(); Errors = 0; Rules = $plan.Rules; Aborted = $true }
            }
        }
        $currentHost = Get-WelaIisHostState
        if ($currentHost.Status -ne 'Installed') {
            Add-WelaIisResult $results 'IIS' 'Failed' $currentHost.Diagnostic
            return [pscustomobject]@{ Action = $Action; Plan = $plan; Results = $results.ToArray(); Errors = 1; Rules = (Get-WelaIisAuditPlan $currentHost).Rules }
        }
        try {
            $backup = New-WelaIisBackup $plan $Control
        } catch {
            Add-WelaIisResult $results 'Backup' 'Failed' "No settings were changed. $_"
            return [pscustomobject]@{ Action = $Action; Plan = $plan; Results = $results.ToArray(); Errors = 1; Rules = $plan.Rules }
        }
    } else {
        Write-Host 'Nothing to change for the selected controls.' -ForegroundColor Cyan
    }
    # Policy first: a SACL produces no event until its subcategory is enabled. Blocked and
    # unreadable items are reported here even when nothing else needs to change.
    try {
        if ($Control -contains 'AuditPolicy') { Set-WelaIisAuditPolicy $plan $results -Backup $backup }
        if ($Control -contains 'Sacl') { Set-WelaIisSacls $plan $results -Backup $backup }
        if ($Control -contains 'W3cLogging') { Set-WelaIisW3cLogging $plan $results -Backup $backup }
        if ($Control -contains 'DfirLogging') { Set-WelaIisDfirLogging $plan $results -Backup $backup }
    } finally {
        if ($backup) {
            try { Complete-WelaIisBackup $backup }
            catch { Add-WelaIisResult $results 'Backup' 'Failed' "Originals retained as $($backup.Id), but the post-change record could not be saved. $_" }
        }
    }
    Write-WelaIisApplicationSummary $results
    $after = if ($hasChanges) { Get-WelaIisAuditPlan } else { $plan }
    if ($hasChanges) {
        Write-Host ''
        Write-Host 'Detection rules after the changes:'
        foreach ($rule in @($after.Rules)) {
            Write-WelaIisLine $(switch ($rule.State) { 'Ready' { 'READY' } 'NotApplicable' { 'N/A' } default { 'MISSING' } }) "$($rule.Title) ($($rule.Source), $($rule.Cve))"
            foreach ($item in @($rule.Missing)) { Write-Host "      - $item" -ForegroundColor DarkGray }
        }
        if ($Control -contains 'DfirLogging') {
            Write-Host ''
            Write-WelaIisDfirReport $after.Dfir 'Recommended logging for investigations (DFIR) after the changes:'
        }
    }
    $errors = @($results | Where-Object { $_.Status -in @('Failed', 'Blocked') }).Count
    if ($hasChanges -and -not $errors) {
        foreach ($group in $Control) {
            if (-not (Test-WelaIisControlComplete $after $group)) {
                Add-WelaIisResult $results $group 'Failed' 'Final verification found unresolved settings. Run audit-iis again to review the current state.'
                $errors++
            }
        }
    }
    Write-Host ''
    if ($errors) { Write-Host "Finished with $errors item(s) that need attention (see [ERROR] and [BLOCKED] above)." -ForegroundColor Red }
    else { Write-Host 'Done. These settings make the events and log lines possible; they do not prove that a rule matched.' -ForegroundColor Cyan }
    return [pscustomobject]@{ Action = 'Configure'; Plan = $plan; Results = $results.ToArray(); Errors = $errors; Rules = $after.Rules; Aborted = $false; BackupId = $(if ($backup.Items.Count) { $backup.Id }) }
}

$usage = @"
Read-only checks:
  ./WELA.ps1 audit-filesize                            # Check Windows event log sizes
  ./WELA.ps1 audit-iis                                 # Check Windows auditing and IIS request logging
  ./WELA.ps1 audit-sacl [-OutType csv]                 # Check file and registry audit entries and coverage
  ./WELA.ps1 audit-settings -Baseline YamatoSecurity    # Compare current settings with a baseline

Configuration:
  ./WELA.ps1 configure -Baseline YamatoSecurity         # Apply the Windows logging baseline
  ./WELA.ps1 configure-iis                              # Configure IIS logging and its Windows audit requirements
  ./WELA.ps1 configure-sacl                             # Configure targeted file and registry auditing
  ./WELA.ps1 configure-sacl -IncludeNoisy               # Include optional high-volume targets
  ./WELA.ps1 configure-sacl -MigrateServiceAuditing     # Replace verified legacy service audit entries

Local rollback:
  ./WELA.ps1 configure      -Action Backup
  ./WELA.ps1 configure      -Action ListBackups
  ./WELA.ps1 configure      -Action Restore -Backup <ID>
  ./WELA.ps1 configure-iis  -Action ListBackups
  ./WELA.ps1 configure-iis  -Action Restore -Backup <ID>
  ./WELA.ps1 configure-sacl -Action ListBackups
  ./WELA.ps1 configure-sacl -Action Restore -Backup <ID>

Other commands:
  ./WELA.ps1 update-rules                               # Update local rule configuration files
  ./WELA.ps1 version                                    # Show the WELA version
  ./WELA.ps1 help                                       # Show this help

Use <command> -Help for options. Review changes before using -Auto to skip confirmation.
"@


[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Write-Host $logo -ForegroundColor Green
Write-Host ""
Write-Host "WELA v$WELAVersion - $WELAReleaseName"
Write-Host ""

# A simple PowerShell script also binds positional parameters and collects unknown
# options in $args. Do not silently treat a typo or misplaced switch as consent.
if ($Cmd -notin 'configure','configure-iis','configure-sacl') {
    foreach ($option in 'Action','Backup','Control','IncludeNoisy','MigrateServiceAuditing') {
        if ($PSBoundParameters.ContainsKey($option)) {
            Write-Host "[ERROR] -$option is a configuration option. Use configure, configure-iis or configure-sacl -Help." -ForegroundColor Red
            exit 1
        }
    }
    if ($Cmd -like 'audit-*' -and $PSBoundParameters.ContainsKey('Auto')) {
        Write-Host "[ERROR] $Cmd is read-only. -Auto is a configuration option." -ForegroundColor Red
        exit 1
    }
}

switch ($Cmd.ToLower()) {
    "audit-settings"  {
        if ($Help -or [string]::IsNullOrEmpty($Baseline)){
            Write-Host "Audit current Windows Event Log settings and compare with baseline"
            Write-Host ""
            Write-Host "Usage: ./WELA.ps1 audit-settings -Baseline <YamatoSecurity|ASD|Microsoft_Client|Microsoft_Server> [-OutType <std|gui|table>]"
            Write-Host ""
            Write-Host "Options:"
            Write-Host "  -Baseline    Specify the baseline (YamatoSecurity, ASD, Microsoft_Client, Microsoft_Server)"
            Write-Host "  -OutType     Output type: std (default) or gui or table"
            Write-Host ""
            return
        }
        try {
            $validGuides = GetBaselineNames
            if ($validGuides -notcontains $Baseline) {
                throw "Invalid Guide specified. Valid options are: $($validGuides -join ', ')."
            }
            AuditLogSetting -outType $OutType -Baseline $Baseline -debug:$Debug
        } catch {
            # A terminating error also stops callers that invoke WELA with &.
            throw "Audit failed. $($_.Exception.Message)"
        }
    }
    "audit-filesize" {
        if ($Help){
            Write-Host "Audit current Windows Event Log file sizes"
            Write-Host ""
            Write-Host "Usage: ./WELA.ps1 audit-filesize"
            Write-Host ""
            Write-Host "Note: the recommended sizes are the same for every baseline, so -Baseline is not required."
            Write-Host ""
            return
        }
        if (-not [string]::IsNullOrEmpty($Baseline) -and $Baseline -ne "YamatoSecurity") {
            Write-Host "Note: audit-filesize uses the same recommended sizes for every baseline; '-Baseline $Baseline' is ignored." -ForegroundColor DarkYellow
            Write-Host ""
        }
        AuditFileSize
    }

    { $_ -in 'configure','audit-iis','audit-sacl','configure-iis','configure-sacl' } {
        $isBaseline = $Cmd -eq 'configure'
        $isIis = $Cmd -in 'audit-iis','configure-iis'
        $readOnly = $Cmd -in 'audit-iis','audit-sacl'
        $validControls = @('AuditPolicy','Sacl')
        if ($isBaseline) { $validControls = $WelaConfigControls }
        if ($isIis) { $validControls += @('W3cLogging', 'DfirLogging') }
        if ($Help) {
            if ($readOnly) {
                if ($isIis) {
                    Write-Host 'Usage: ./WELA.ps1 audit-iis'
                    Write-Host 'Read-only. Check audit policy, ASP.NET audit entries and IIS W3C logging per site and application.'
                    Write-Host 'Central W3C logging also requires s-sitename (SiteName). Hosts without W3SVC are skipped.'
                    Write-Host 'A separate section lists the logging recommended for investigations: more W3C fields,'
                    Write-Host 'X-Forwarded-For, the ETW copy of the request log and the IIS configuration event log.'
                    Write-Host 'Unknown, unreadable or blocked settings exit 1. Ordinary missing settings exit 0.'
                } else {
                    Write-Host 'Usage: ./WELA.ps1 audit-sacl [-OutType std|csv]'
                    Write-Host 'Read-only. Check default, optional and IIS targets without mounting user hives.'
                    Write-Host 'CSV writes WELA-Sacl-Targets.csv and WELA-Sacl-Rules.csv in the WELA directory.'
                }
                return
            }
            if ($isBaseline) {
                Write-Host 'Usage: ./WELA.ps1 configure [-Action Configure] [-Baseline YamatoSecurity] [-Control <groups>] [-Auto]'
                Write-Host '       ./WELA.ps1 configure -Action Backup [-Control <groups>]'
            } else { Write-Host "Usage: ./WELA.ps1 $Cmd [-Action Configure] [-Control <groups>] [-Auto]" }
            Write-Host "       ./WELA.ps1 $Cmd -Action ListBackups"
            Write-Host "       ./WELA.ps1 $Cmd -Action Restore -Backup <ID> [-Control <groups>] [-Auto]"
            Write-Host ''
            Write-Host 'Configure is the default. WELA backs up changes on this computer. Use the exact ID from ListBackups.'
            Write-Host "  -Control  Select setting groups (default: $($validControls -join ','))."
            Write-Host '  -Auto     Skip confirmation for Configure or Restore. Interactive Restore defaults to No.'
            if ($isBaseline) {
                Write-Host 'Backup saves current baseline settings without applying them. It does not save event records.'
                Write-Host 'Configure and Restore automatically back up changes. Restoring a manual snapshot replaces later edits.'
                Write-Host 'Use 64-bit PowerShell as Administrator. Configure preserves an existing outgoing NTLM deny by default. Changing the CA audit filter may restart Certificate Services.'
            } elseif ($isIis) {
                Write-Host 'Run audit-iis first. Configure enables File System and Registry success auditing, targeted SACLs'
                Write-Host 'and IIS W3C request logging. DfirLogging adds the recommended W3C fields, the X-Forwarded-For'
                Write-Host 'custom field and the ETW target, and enables the IIS-Logging and IIS-Configuration event logs.'
                Write-Host 'It never installs features or changes the central logging mode.'
                Write-Host 'Hosts without W3SVC are skipped. Check log capacity and query-string privacy.'
                Write-Host 'Restoring the AppCmd backup (W3cLogging or DfirLogging) stops IIS and reverts server-wide settings.'
                Write-Host 'Only groups that changed IIS select that backup. Restoring event logs alone leaves IIS running.'
                Write-Host 'Use -Control AuditPolicy,Sacl to restore Windows auditing only.'
            } else {
                Write-Host '  -IncludeNoisy            Also add high-volume service, TaskCache and profile entries.'
                Write-Host '  -MigrateServiceAuditing  Retire the two legacy entries after verifying narrower service auditing.'
                Write-Host 'Run audit-sacl first. Configure enables File System, Registry and Handle Manipulation success and'
                Write-Host 'failure auditing. Targets come from config/audit_sacl_targets.json. Local profiles (including'
                Write-Host 'Default) may be mounted temporarily. Missing files and existing-only keys are skipped.'
                Write-Host 'Restore changes only audit entries and policy. Provisioned registry keys and their data are kept.'
                Write-Host 'Restore reports missing or retired targets and skips them. Conflicting changes block restoration.'
                Write-Host 'Review the origin of legacy entries before migration. Identical administrator entries cannot be distinguished.'
            }
            return
        }
        if ($args.Count -or (-not $isBaseline -and $PSBoundParameters.ContainsKey('Baseline')) -or $PSBoundParameters.ContainsKey('Debug') -or
            ($Cmd -ne 'audit-sacl' -and $PSBoundParameters.ContainsKey('OutType')) -or
            ($Cmd -eq 'audit-sacl' -and $OutType -notin 'std','csv')) {
            Write-Host "[ERROR] Unexpected arguments for $Cmd. Use $Cmd -Help." -ForegroundColor Red
            exit 1
        }
        if (-not $readOnly) {
            $saclOptions = $PSBoundParameters.ContainsKey('IncludeNoisy') -or $PSBoundParameters.ContainsKey('MigrateServiceAuditing')
            $actions = @('Configure','ListBackups','Restore')
            if ($isBaseline) { $actions += 'Backup' }
            if ($Action -notin $actions) {
                Write-Host "[ERROR] Invalid -Action '$Action'. Use $($actions -join ', ')." -ForegroundColor Red
                exit 1
            }
            if ($isBaseline -and $PSBoundParameters.ContainsKey('Baseline') -and
                ($Baseline -ne 'YamatoSecurity' -or $Action -notin 'Configure','Backup')) {
                Write-Host '[ERROR] Only -Baseline YamatoSecurity is supported for Configure or Backup.' -ForegroundColor Red
                exit 1
            }
            $pattern = if ($isBaseline) { $WelaConfigBackupPattern } elseif ($isIis) { $WelaIisBackupPattern } else { $WelaSaclBackupPattern }
            if ($Action -eq 'Restore' -and $Backup -cnotmatch $pattern) {
                Write-Host "[ERROR] Restore requires -Backup with the exact ID from $Cmd -Action ListBackups." -ForegroundColor Red
                exit 1
            }
            if ($Action -ne 'Restore' -and $PSBoundParameters.ContainsKey('Backup')) {
                Write-Host '[ERROR] -Backup is only used with Restore.' -ForegroundColor Red
                exit 1
            }
            if ($Action -eq 'ListBackups' -and ($PSBoundParameters.ContainsKey('Control') -or $PSBoundParameters.ContainsKey('Auto'))) {
                if ($isBaseline) { Write-Host '[ERROR] ListBackups does not accept -Control or -Auto.' -ForegroundColor Red }
                else { Write-Host '[ERROR] -Control and -Auto are only used with Configure or Restore.' -ForegroundColor Red }
                exit 1
            }
            if ($Action -eq 'Backup' -and $PSBoundParameters.ContainsKey('Auto')) {
                Write-Host '[ERROR] Backup already runs without confirmation. Omit -Auto.' -ForegroundColor Red
                exit 1
            }
            # powershell -File passes "AuditPolicy,Sacl" as one string.
            $selected = $validControls
            if ($PSBoundParameters.ContainsKey('Control')) {
                $groups = @(foreach ($value in $Control) { foreach ($part in ("$value" -split ',')) { $part.Trim() } })
                if (-not $groups.Count -or $groups -contains '') {
                    Write-Host '[ERROR] Invalid -Control. Specify one or more non-empty control names.' -ForegroundColor Red
                    exit 1
                }
                $unknown = @($groups | Where-Object { $validControls -notcontains $_ })
                if ($unknown.Count) {
                    Write-Host "[ERROR] Invalid -Control '$($unknown -join ', ')'. Use $($validControls -join ', ')." -ForegroundColor Red
                    exit 1
                }
                $selected = @($validControls | Where-Object { $groups -contains $_ })
            }
            if ($saclOptions -and ($isIis -or $Action -ne 'Configure' -or $selected -notcontains 'Sacl')) {
                Write-Host '[ERROR] -IncludeNoisy and -MigrateServiceAuditing apply only when configuring SACLs with configure-sacl.' -ForegroundColor Red
                exit 1
            }
        }
        try {
            if (-not (TestWindows)) { throw "'$Cmd' can only run on Windows." }
            if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
                throw "Run '$Cmd' in 64-bit PowerShell to avoid redirected registry and System32 paths."
            }
            if (-not (TestAdministrator)) { throw "'$Cmd' requires Administrator privileges." }

            if ($isBaseline) {
                ConfigureAuditSettings -Action $Action -Backup $Backup -Control $selected -Auto:$Auto
                return
            }
            # Neither check accepts an action from the caller or opens a backup.
            if ($Cmd -eq 'audit-sacl') { exit (Invoke-WelaSaclAuditing $OutType) }
            if ($Cmd -eq 'audit-iis') {
                if ((Invoke-WelaIisAuditing -Action Audit).Errors) { exit 1 }
                return
            }
            if ($Action -eq 'ListBackups') {
                $directory = Get-WelaBackupDirectory -Sacl:(-not $isIis) -AllowMissing
                $filter = if ($isIis) { '*.before' } else { '*.backup' }
                $ids = @(if ($directory) {
                    Get-ChildItem -LiteralPath $directory -File -Filter $filter -ErrorAction Stop |
                        Where-Object { $_.BaseName -cmatch $pattern } | Sort-Object Name -Descending
                })
                if (-not $ids.Count) { Write-Host "No local backups for $Cmd yet."; return }
                Write-Host "Backup IDs in $directory (UTC, newest first):"
                foreach ($file in $ids) { Write-Host "  $($file.BaseName)" }
                return
            }
            if ($Action -eq 'Restore') {
                if ($isIis) {
                    if (-not (Restore-WelaIisBackup -Id $Backup -Control $selected -Auto:$Auto)) { exit 1 }
                } else { Restore-WelaSaclBackup -Id $Backup -Control $selected -Auto:$Auto }
                return
            }
            if ($isIis) {
                if ((Invoke-WelaIisAuditing -Action Configure -Control $selected -Auto:$Auto).Errors) { exit 1 }
            } else {
                Set-AuditSacl -Control $selected -Auto:$Auto -IncludeNoisy:$IncludeNoisy -MigrateServiceAuditing:$MigrateServiceAuditing
            }
        } catch {
            Write-Host "[ERROR] $_" -ForegroundColor Red
            exit 1
        }
    }
    { $_ -in 'iis-auditing','sacl-auditing' } {
        Write-Host '[ERROR] Use audit-iis or audit-sacl to inspect settings. Use configure-iis or configure-sacl to change them.' -ForegroundColor Red
        exit 1
    }

    "update-rules" {
        if ($Help) {
            Write-Host "Update detection rule configuration files from GitHub repository"
            Write-Host ""
            Write-Host "Usage: ./WELA.ps1 update-rules"
            Write-Host ""
            Write-Host "Download and update rule configuration files from GitHub repository"
            Write-Host ""
            return
        }
        UpdateRules
    }
    "version" {
        # バージョンはバナーで表示済みなので、ここでは何もしない
    }
    "help" {
        Write-Host $usage
    }
    default {
        Write-Host "Invalid command. Use 'help' to see available commands."
        Write-Host $usage
    }
}
