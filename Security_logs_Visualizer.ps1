<#
    Multi-Source EDR Visualizer - ULTIMATE EDITION v4.0 (PowerShell 7+)
    - MDE-Inspired Triage UI: Collapsible Filter Drawer, Event Flagging, Event Inspector, Light/Dark Theme Toggle
    - Async Runspace Ingestion: Non-blocking UI with high-speed Generic.List collections
    - Full-Chain Lineage & Pivot: Ancestor + recursive descendant process tree reconstruction
    - Behavioral Detection Engine: Auto-tags suspicious parent-child chains, encoded PS, persistence, and LSASS access
    - Expanded Telemetry: Sysmon (1,3,8,10,11,12-14,22), Security (4624,4688,4698,4720,5031,5152-5159,5379), Defender, FW, PS (4103,4104)
    - On-Demand VirusTotal v3 API Integration + Browser Fallback
#>

#requires -Version 7.0

# --- CONFIGURATION: Put your VirusTotal API Key here ---
$script:VT_API_KEY = "YOUR_API_KEY_HERE"

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

# ==============================================================================
# 1. DETECTION RULES & PARSING ENGINE (Exportable to Runspace)
# ==============================================================================
$script:ParserDefinitions = {
    function Get-BehavioralAlert {
        param(
            [string]$Image,
            [string]$ParentImage,
            [string]$CommandLine,
            [string]$Details,
            [string]$LogType,
            [string]$EventID
        )

        $imgLow = ($Image ?? "").ToLowerInvariant()
        $parLow = ($ParentImage ?? "").ToLowerInvariant()
        $cmdLow = ($CommandLine ?? $Details ?? "").ToLowerInvariant()

        if ($LogType -eq "Defender") {
            return "Malware / Threat Detection"
        }
        if ($parLow -match '(winword|excel|powerpnt|outlook|onenote|msaccess)\.exe$' -and
            $imgLow -match '(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$') {
            return "Office Spawning Suspicious Shell"
        }
        if ($imgLow -match '(powershell|pwsh)\.exe$' -and
            $cmdLow -match '(-enc\b|-encodedcommand\b|frombase64string|invoke-expression|\biex\b|downloadstring|net\.webclient|-w\s+hidden)') {
            return "Suspicious / Obfuscated PowerShell"
        }
        if ($imgLow -match '\\(users\\public|appdata\\local\\temp|windows\\temp|programdata)\\') {
            return "Execution from Staging/Temp Path"
        }
        if ($EventID -eq "10" -and $cmdLow -match 'lsass\.exe') {
            return "Credential Access (LSASS Handle)"
        }
        if ($EventID -eq "8" -and $LogType -eq "Sysmon") {
            return "Process Injection (CreateRemoteThread)"
        }
        if (($EventID -in @("12","13","14") -and $cmdLow -match '\\currentversion\\run') -or $EventID -eq "4698") {
            return "Persistence Mechanism Created"
        }
        if ($EventID -eq "4720") {
            return "New Local Account Created"
        }
        return ""
    }

    function Get-CombinedEDREvents {
        param(
            [string]$Path = $null,
            [string[]]$LiveLogs = @()
        )

        $parsedList = [System.Collections.Generic.List[object]]::new()
        $lookbackTime = (Get-Date).AddDays(-1)

        # --- W3C FIREWALL .LOG PARSER ---
        if ($Path -and $Path.EndsWith(".log", [System.StringComparison]::OrdinalIgnoreCase)) {
            $logLines = Get-Content -Path $Path -ErrorAction SilentlyContinue
            foreach ($line in $logLines) {
                if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }
                $parts = $line -split '\s+'
                if ($parts.Count -ge 8) {
                    $timeCreated = [datetime]::MinValue
                    if (-not [datetime]::TryParse("$($parts[0]) $($parts[1])", [ref]$timeCreated)) {
                        $timeCreated = Get-Date
                    }
                    $action = $parts[2].ToUpperInvariant()
                    $proto  = $parts[3]
                    $srcIp  = $parts[4]
                    $dstIp  = $parts[5]
                    $srcPrt = $parts[6]
                    $dstPrt = $parts[7]

                    $actType = if ($action -match "DROP|BLOCK") { "FirewallBlocked" } else { "FirewallAllowed" }
                    $details = "FW $action`: $srcIp`:$srcPrt -> $dstIp`:$dstPrt | Proto: $proto"

                    $parsedList.Add([PSCustomObject]@{
                        TimeCreated  = $timeCreated
                        EventID      = "W3C-FW"
                        Provider     = "pfirewall.log"
                        LogType      = "Firewall"
                        EventGroup   = "Firewall"
                        ActionType   = $actType
                        Image        = "Network/Firewall"
                        ParentImage  = "N/A"
                        CommandLine  = ""
                        User         = "N/A"
                        Hash         = "N/A"
                        DestIP       = $dstIp
                        DNSQuery     = "N/A"
                        Details      = $details
                        FullPayload  = $details
                        RawXml       = $line
                        PGUID        = $null
                        PPGUID       = $null
                        IsProcessNew = $false
                        AlertReason  = ""
                        IsFlagged    = $false
                        VTReputation = "-"
                    })
                }
            }
            return ,$parsedList
        }

        $rawEvents = [System.Collections.Generic.List[object]]::new()
        try {
            if ($Path) {
                if ($Path.EndsWith(".xml", [System.StringComparison]::OrdinalIgnoreCase)) {
                    [xml]$xmlFile = Get-Content -Path $Path -Raw
                    foreach ($node in $xmlFile.SelectNodes("//*[local-name()='Event']")) {
                        $rawEvents.Add($node)
                    }
                } else {
                    foreach ($ev in (Get-WinEvent -Path $Path -Oldest -ErrorAction Stop)) {
                        $rawEvents.Add($ev)
                    }
                }
            } elseif ($LiveLogs.Count -gt 0) {
                foreach ($log in $LiveLogs) {
                    $evBatch = Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $lookbackTime } -ErrorAction SilentlyContinue
                    if ($evBatch) {
                        foreach ($ev in $evBatch) { $rawEvents.Add($ev) }
                    }
                }
            }
        } catch {
            return ,$parsedList
        }

        foreach ($e in $rawEvents) {
            $xmlDoc = $null
            try {
                if ($e.ToXml) {
                    $xmlDoc = [xml]$e.ToXml()
                } elseif ($e -is [System.Xml.XmlElement]) {
                    $xmlDoc = [System.Xml.XmlDocument]::new()
                    $xmlDoc.AppendChild($xmlDoc.ImportNode($e, $true)) | Out-Null
                } else {
                    $xmlDoc = [xml]$e
                }
            } catch { continue }

            $eventNode = $xmlDoc.Event ?? $xmlDoc.SelectNodes("//*[local-name()='Event']")[0]
            if ($null -eq $eventNode) { continue }

            $id = [int]($eventNode.System.EventID.'#text' ?? $eventNode.System.EventID ?? 0)
            $provider = [string]($eventNode.System.Provider.Name ?? "Unknown")
            $rawTime = $eventNode.System.TimeCreated.SystemTime ?? $eventNode.System.TimeCreated
            $timeCreated = if ($rawTime) { [datetime]$rawTime } else { Get-Date }

            $data = @{}
            $dataNodes = $eventNode.EventData.Data
            if ($dataNodes) {
                foreach ($node in $dataNodes) {
                    if ($node.Name) { $data[$node.Name] = $node.'#text' }
                    else { $data["Param_$($data.Count)"] = $node.InnerText }
                }
            }

            $detectedUser = $data.TargetUserName ?? $data.SubjectUserName ?? $data.User ?? $data.ModifyingUser ?? "N/A"
            if ($detectedUser -eq "N/A" -and $eventNode.System.Security.UserID) {
                $detectedUser = $eventNode.System.Security.UserID
            }

            $imagePath = $data.NewProcessName ?? $data.Image ?? $data.SourceImage ?? $data.ProcessName ?? $data.Application ?? $data.ModifyingApplication ?? $data.ApplicationPath ?? "System/EDR"
            if ([string]::IsNullOrWhiteSpace($imagePath)) { $imagePath = "System/EDR" }
            $parentImage = $data.ParentImage ?? $data.ParentProcessName ?? "N/A"
            $cmdLine = $data.CommandLine ?? ""

            $pGuid  = $data.ProcessGuid ?? $data.SourceProcessGuid ?? $data.NewProcessId ?? $data.ProcessId
            $ppGuid = $data.ParentProcessGuid ?? $data.CreatorProcessId ?? $data.ParentProcessId

            $sha256 = "N/A"
            if ($data.Hashes -match 'SHA256=([A-Fa-f0-9]{64})') { $sha256 = $Matches[1] }

            $destIp = "N/A"
            $dnsQuery = "N/A"
            $details = ""
            $fullPayload = ""
            $logType = "Unknown"
            $eventGroup = "Other"
            $actionType = "Event_$id"
            $isProcessNew = $false

            if ($provider -like "*Windows Defender*") {
                $logType = "Defender"
                $eventGroup = "Defender"
                $actionType = "MalwareDetected"
                $threat = $data.'Threat Name' ?? $data.ThreatName ?? "Unknown Threat"
                $action = $data.'Action Name' ?? $data.ActionName ?? "Action Taken"
                $resPath = $data.Path ?? $data.'Resource Path' ?? "Unknown Path"
                $details = "DEFENDER: $action on $threat | Path: $resPath"
                $fullPayload = $details
            }
            elseif ($provider -like "*Windows Firewall*") {
                $logType = "Firewall"
                $eventGroup = "Firewall"
                $ruleName = $data.RuleName ?? $data.ModifyingRuleName ?? "Unknown Rule"
                switch ($id) {
                    2004 { $actionType = "FirewallRuleAdded";    $details = "FW RULE ADDED: $ruleName" }
                    2005 { $actionType = "FirewallRuleModified"; $details = "FW RULE MODIFIED: $ruleName" }
                    2006 { $actionType = "FirewallRuleDeleted";  $details = "FW RULE DELETED: $ruleName" }
                    2010 { $actionType = "FirewallProfileSet";   $details = "FW PROFILE CHANGED: $($data.InterfaceName) ($($data.OldProfile) -> $($data.NewProfile))" }
                    2033 { $actionType = "FirewallBlocked";      $details = "FW BLOCK (EVAL): Rule $ruleName" }
                    2052 { $actionType = "FirewallRuleChanged";  $details = "FW RULE CHANGED: $ruleName" }
                    2097 {
                        $dir = switch ($data.Direction) { "1" { "In" } "2" { "Out" } default { $data.Direction } }
                        $act = switch ($data.Action) { "2" { "Block" } "3" { "Allow" } default { $data.Action } }
                        $actionType = if ($act -eq "Block") { "FirewallBlocked" } else { "FirewallRuleUpdated" }
                        $details = "FW RULE UPDATE: $ruleName | Dir: $dir | Action: $act"
                    }
                    default { $actionType = "FirewallConfig"; $details = "FW CONFIG: Rule $ruleName | ID: $id" }
                }
            }
            elseif ($provider -like "*Security-Auditing*") {
                $logType = "Security"
                switch ($id) {
                    4624 {
                        $eventGroup = "Security"; $actionType = "UserLogon"
                        $destIp = $data.IpAddress ?? "Local"
                        $details = "LOGON: Type $($data.LogonType) - Target: $($data.TargetUserName) - IP: $destIp"
                    }
                    4688 {
                        $eventGroup = "Process"; $actionType = "ProcessCreated"; $isProcessNew = $true
                        $details = "PROCESS: $($data.NewProcessName) $($data.CommandLine)"
                    }
                    4698 {
                        $eventGroup = "Security"; $actionType = "ScheduledTaskCreated"
                        $details = "TASK CREATED: $($data.TaskName)"
                        $fullPayload = $data.TaskContent ?? $details
                    }
                    4720 {
                        $eventGroup = "Security"; $actionType = "UserAccountCreated"
                        $details = "USER CREATED: $($data.TargetUserName) by $($data.SubjectUserName)"
                    }
                    4798 {
                        $eventGroup = "Security"; $actionType = "GroupEnumerated"
                        $details = "GROUP ENUM: $($data.TargetUserName)"
                    }
                    5031 {
                        $eventGroup = "Firewall"; $actionType = "FirewallBlocked"
                        $details = "FW SERVICE BLOCK: App $($data.Application) blocked incoming"
                    }
                    { $_ -in 5152, 5153, 5155, 5157, 5159 } {
                        $eventGroup = "Firewall"; $actionType = "WfpBlocked"
                        $destIp = $data.DestAddress ?? "N/A"
                        $details = "WFP BLOCK ($id): $($data.SourceAddress):$($data.SourcePort) -> $destIp`:$($data.DestPort) | Proto: $($data.Protocol)"
                    }
                    { $_ -in 5154, 5156, 5158 } {
                        $eventGroup = "Firewall"; $actionType = "WfpAllowed"
                        $destIp = $data.DestAddress ?? "N/A"
                        $details = "WFP ALLOW ($id): $($data.SourceAddress):$($data.SourcePort) -> $destIp`:$($data.DestPort) | Proto: $($data.Protocol)"
                    }
                    5379 {
                        $eventGroup = "Security"; $actionType = "CredentialRead"
                        $details = "CRED READ: By $($data.SubjectUserName) for $($data.TargetUserName)"
                    }
                    default { $eventGroup = "Security"; $details = "Security ID $id" }
                }
            }
            elseif ($provider -like "*Sysmon*") {
                $logType = "Sysmon"
                switch ($id) {
                    1  {
                        $eventGroup = "Process"; $actionType = "ProcessCreated"; $isProcessNew = $true
                        $details = "PROCESS: $($data.CommandLine)"
                        $fullPayload = $data.CommandLine
                    }
                    3  {
                        $eventGroup = "Network"; $actionType = "NetworkConnection"
                        $destIp = $data.DestinationIp ?? "N/A"
                        $details = "NETWORK: $($data.SourceIp):$($data.SourcePort) -> $destIp`:$($data.DestinationPort) ($($data.DestinationHostname))"
                    }
                    8  {
                        $eventGroup = "Process"; $actionType = "CreateRemoteThread"
                        $details = "REMOTE THREAD: $($data.SourceImage) -> $($data.TargetImage)"
                    }
                    10 {
                        $eventGroup = "Process"; $actionType = "ProcessAccess"
                        $details = "PROCESS ACCESS: $($data.SourceImage) -> $($data.TargetImage) (Mask: $($data.GrantedAccess))"
                    }
                    11 {
                        $eventGroup = "File & Registry"; $actionType = "FileCreated"
                        $details = "FILE CREATED: $($data.TargetFilename)"
                    }
                    { $_ -in 12, 13, 14 } {
                        $eventGroup = "File & Registry"; $actionType = "RegistryModified"
                        $details = "REGISTRY ($($data.EventType)): $($data.TargetObject) | Details: $($data.Details)"
                    }
                    22 {
                        $eventGroup = "Network"; $actionType = "DnsQuery"
                        $dnsQuery = $data.QueryName ?? "N/A"
                        $details = "DNS QUERY: $dnsQuery -> $($data.QueryResults)"
                    }
                    default { $eventGroup = "Process"; $details = "Sysmon ID $id" }
                }
            }
            elseif ($provider -like "*PowerShell*") {
                $logType = "PowerShell"
                $eventGroup = "PowerShell"
                if ($imagePath -eq "System/EDR") { $imagePath = "powershell.exe" }
                switch ($id) {
                    4104 {
                        $actionType = "ScriptBlockExecuted"
                        $scriptBlock = $data.ScriptBlockText ?? ""
                        $fullPayload = $scriptBlock
                        $cleanScript = ($scriptBlock -replace '[\r\n\t]+', ' ').Trim()
                        $preview = if ($cleanScript.Length -gt 220) { $cleanScript.Substring(0, 220) + "..." } else { $cleanScript }
                        $details = if ($preview) { "PS SCRIPT: $preview" } else { "PS SCRIPT BLOCK (Empty)" }
                    }
                    4103 {
                        $actionType = "PipelineExecution"
                        $fullPayload = $data.Payload ?? ""
                        $cleanPayload = ($fullPayload -replace '[\r\n\t]+', ' ').Trim()
                        $preview = if ($cleanPayload.Length -gt 220) { $cleanPayload.Substring(0, 220) + "..." } else { $cleanPayload }
                        $details = "PS PIPELINE: $preview"
                    }
                    default { $actionType = "PowerShellEvent"; $details = "PS EVENT ID $id" }
                }
            }

            if ([string]::IsNullOrWhiteSpace($details) -or $details -match "^(Security|Sysmon) ID \d+$") {
                $details = ($data.GetEnumerator() | Select-Object -First 4 | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join " | "
            }
            if ([string]::IsNullOrWhiteSpace($fullPayload)) { $fullPayload = $details }

            $alertReason = Get-BehavioralAlert -Image $imagePath -ParentImage $parentImage -CommandLine $cmdLine -Details $fullPayload -LogType $logType -EventID ([string]$id)

            $parsedList.Add([PSCustomObject]@{
                TimeCreated  = $timeCreated
                EventID      = [string]$id
                Provider     = $provider
                LogType      = $logType
                EventGroup   = $eventGroup
                ActionType   = $actionType
                Image        = $imagePath
                ParentImage  = $parentImage
                CommandLine  = $cmdLine
                User         = $detectedUser
                Hash         = $sha256
                DestIP       = $destIp
                DNSQuery     = $dnsQuery
                Details      = $details
                FullPayload  = $fullPayload
                RawXml       = $xmlDoc.OuterXml
                PGUID        = $pGuid
                PPGUID       = $ppGuid
                IsProcessNew = $isProcessNew
                AlertReason  = $alertReason
                IsFlagged    = (-not [string]::IsNullOrEmpty($alertReason))
                VTReputation = "-"
            })
        }
        return ,$parsedList
    }
}

# Load parser functions into current scope as well
. $script:ParserDefinitions

# ==============================================================================
# 2. PROCESS LINEAGE, FULL-CHAIN PIVOT & REPORT ENGINE
# ==============================================================================
function Get-EDRTreeView {
    param([System.Collections.Generic.IEnumerable[object]]$Events)
    $treeRows = [System.Collections.Generic.List[object]]::new()
    if ($null -eq $Events) { return $treeRows }

    # Pass 1: Index Process Creation events first so network/DNS events never overwrite parent links
    $ProcessMap = @{}
    foreach ($e in $Events) {
        if ($e.PGUID -and $e.IsProcessNew) {
            $ProcessMap[$e.PGUID] = $e
        }
    }
    # Pass 2: Backfill any PGUIDs seen only in child/telemetry events
    foreach ($e in $Events) {
        if ($e.PGUID -and -not $ProcessMap.ContainsKey($e.PGUID)) {
            $ProcessMap[$e.PGUID] = $e
        }
    }

    $sortedEvents = $Events | Sort-Object TimeCreated
    foreach ($item in $sortedEvents) {
        $depth = 0
        $visited = [System.Collections.Generic.HashSet[string]]::new()
        $current = $item

        if (-not $item.IsProcessNew -and $item.PGUID -and $ProcessMap.ContainsKey($item.PGUID) -and $ProcessMap[$item.PGUID].IsProcessNew) {
            $depth = 1
            $current = $ProcessMap[$item.PGUID]
        }

        while ($current.PPGUID -and $ProcessMap.ContainsKey($current.PPGUID) -and $depth -lt 12) {
            if (-not $visited.Add($current.PPGUID)) { break }
            $depth++
            $current = $ProcessMap[$current.PPGUID]
        }

        $indent = "   " * $depth
        $treeMarker = if ($depth -gt 0) { "┗━━ " } else { "■ " }
        $flagGlyph = if ($item.IsFlagged) { "⚑" } else { "⚐" }
        $hasAlert = (-not [string]::IsNullOrEmpty($item.AlertReason))
        $alertBadge = if ($hasAlert) { "⚠️ $($item.AlertReason)" } else { "" }

        $treeRows.Add([PSCustomObject]@{
            FlagGlyph    = $flagGlyph
            HasAlert     = $hasAlert
            AlertBadge   = $alertBadge
            Time         = $item.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss.fff")
            ActionType   = $item.ActionType
            LogType      = $item.LogType
            EventGroup   = $item.EventGroup
            User         = $item.User
            EventID      = $item.EventID
            VTReputation = $item.VTReputation
            Hash         = $item.Hash
            DestIP       = $item.DestIP
            DNSQuery     = $item.DNSQuery
            ActivityTree = "$indent$treeMarker[$($item.EventID)] $($item.Image)`n$indent    ┗━━ $($item.Details)"
            RawDate      = $item.TimeCreated
            PGUID        = $item.PGUID
            PPGUID       = $item.PPGUID
            Details      = $item.Details
            SourceRef    = $item
        })
    }
    return $treeRows
}

function Get-FullProcessChain {
    param(
        [System.Collections.Generic.List[object]]$AllEvents,
        [string]$TargetPGUID
    )
    $chainGuids = [System.Collections.Generic.HashSet[string]]::new()
    if ([string]::IsNullOrWhiteSpace($TargetPGUID)) { return @() }

    $procLookup = @{}
    $childrenLookup = @{}
    foreach ($ev in $AllEvents) {
        if ($ev.PGUID) {
            if (-not $procLookup.ContainsKey($ev.PGUID) -or $ev.IsProcessNew) {
                $procLookup[$ev.PGUID] = $ev
            }
        }
        if ($ev.PPGUID -and $ev.PGUID) {
            if (-not $childrenLookup.ContainsKey($ev.PPGUID)) {
                $childrenLookup[$ev.PPGUID] = [System.Collections.Generic.List[string]]::new()
            }
            $childrenLookup[$ev.PPGUID].Add($ev.PGUID)
        }
    }

    # 1. Walk UP to capture full ancestor chain
    $curr = $TargetPGUID
    while ($curr -and $chainGuids.Add($curr)) {
        if ($procLookup.ContainsKey($curr) -and $procLookup[$curr].PPGUID) {
            $curr = $procLookup[$curr].PPGUID
        } else {
            break
        }
    }

    # 2. Walk DOWN (BFS) from TargetPGUID to capture all recursive descendants
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($TargetPGUID)
    while ($queue.Count -gt 0) {
        $node = $queue.Dequeue()
        if ($childrenLookup.ContainsKey($node)) {
            foreach ($childGuid in $childrenLookup[$node]) {
                if ($chainGuids.Add($childGuid)) {
                    $queue.Enqueue($childGuid)
                }
            }
        }
    }

    $matched = [System.Collections.Generic.List[object]]::new()
    foreach ($ev in $AllEvents) {
        if (($ev.PGUID -and $chainGuids.Contains($ev.PGUID)) -or ($ev.PPGUID -and $chainGuids.Contains($ev.PPGUID))) {
            $matched.Add($ev)
        }
    }
    return $matched
}

function ConvertTo-HtmlReport {
    param($DataItems, [string]$Title = "EDR Investigation Activity Report")
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append(@"
<html><head><meta charset="utf-8"><style>
    body { font-family: 'Segoe UI', sans-serif; margin: 28px; background-color: #f4f6f9; color: #1f2328; }
    h2 { color: #0078D4; border-bottom: 2px solid #0078D4; padding-bottom: 8px; }
    .meta { color: #57606a; font-size: 13px; margin-bottom: 16px; }
    table { width: 100%; border-collapse: collapse; background: white; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
    th { background-color: #0078D4; color: white; padding: 10px; text-align: left; font-size: 12px; }
    td { padding: 8px 10px; border-bottom: 1px solid #e1e4e8; font-family: 'Consolas', monospace; font-size: 11px; vertical-align: top; }
    tr.alert-row { background-color: #fff2f0; }
    tr.flagged-row { background-color: #fffbe6; }
    .tree { white-space: pre-wrap; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; background: #cf222e; color: white; font-weight: bold; }
</style></head>
<body>
    <h2>$Title</h2>
    <div class="meta">Generated: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") | Total Events: $($DataItems.Count)</div>
    <table><tr><th>Flag</th><th>Time</th><th>Action Type</th><th>Log Type</th><th>User</th><th>Alert</th><th>VT Intel</th><th>Dest IP</th><th>DNS Query</th><th>Activity Tree</th></tr>
"@)
    foreach ($row in $DataItems) {
        $rowClass = if ($row.AlertBadge) { " class='alert-row'" } elseif ($row.FlagGlyph -eq "⚑") { " class='flagged-row'" } else { "" }
        $cleanTree = [System.Net.WebUtility]::HtmlEncode($row.ActivityTree)
        $cleanAlert = if ($row.AlertBadge) { "<span class='badge'>$([System.Net.WebUtility]::HtmlEncode($row.AlertBadge))</span>" } else { "-" }
        [void]$sb.Append("<tr$rowClass><td>$($row.FlagGlyph)</td><td>$($row.Time)</td><td>$($row.ActionType)</td><td>$($row.LogType)</td><td>$([System.Net.WebUtility]::HtmlEncode($row.User))</td><td>$cleanAlert</td><td>$($row.VTReputation)</td><td>$($row.DestIP)</td><td>$([System.Net.WebUtility]::HtmlEncode($row.DNSQuery))</td><td class='tree'>$cleanTree</td></tr>")
    }
    [void]$sb.Append("</table></body></html>")
    return $sb.ToString()
}

# ==============================================================================
# 3. UI: STARTUP SOURCE SELECTOR
# ==============================================================================
$selectorXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Multi-Source EDR Visualizer v4.0 - Telemetry Source" Height="350" Width="410"
        WindowStartupLocation="CenterScreen" Background="#F8F9FA" ResizeMode="NoResize">
    <StackPanel Margin="22">
        <TextBlock Text="Select Live Telemetry Channels (Last 24h)" FontWeight="SemiBold" FontSize="15" Foreground="#1F2328" Margin="0,0,0,12"/>
        <CheckBox x:Name="ChkSysmon" Content="Sysmon Operational (Process, Network, DNS, File, Reg)" IsChecked="True" Margin="0,5"/>
        <CheckBox x:Name="ChkPowerShell" Content="PowerShell Operational (Script Blocks 4104 &amp; Pipeline)" IsChecked="True" Margin="0,5"/>
        <CheckBox x:Name="ChkDefender" Content="Windows Defender Operational (Detections)" IsChecked="True" Margin="0,5"/>
        <CheckBox x:Name="ChkSecurity" Content="Windows Security (Logons, 4688, Tasks, WFP)" IsChecked="False" Margin="0,5"/>
        <CheckBox x:Name="ChkFirewall" Content="Adv. Security Firewall (Rule &amp; Profile Changes)" IsChecked="False" Margin="0,5"/>
        <UniformGrid Columns="2" Margin="0,20,0,0">
            <Button x:Name="BtnLive" Content="⚡ Collect Live Logs" Height="36" Margin="0,0,6,0" Background="#0078D4" Foreground="White" FontWeight="SemiBold" BorderThickness="0"/>
            <Button x:Name="BtnManual" Content="📂 Open Offline Files" Height="36" Margin="6,0,0,0" Background="#E9ECEF" Foreground="#1F2328" BorderThickness="0"/>
        </UniformGrid>
    </StackPanel>
</Window>
"@

$selector = [Windows.Markup.XamlReader]::Load([System.Xml.XmlNodeReader]::new([xml]$selectorXaml))
$script:selectedLogs = [System.Collections.Generic.List[string]]::new()
$script:openOfflineOnStart = $false

$selector.FindName('BtnLive').Add_Click({
    if ($selector.FindName('ChkSecurity').IsChecked)   { $script:selectedLogs.Add("Security") }
    if ($selector.FindName('ChkDefender').IsChecked)   { $script:selectedLogs.Add("Microsoft-Windows-Windows Defender/Operational") }
    if ($selector.FindName('ChkSysmon').IsChecked)     { $script:selectedLogs.Add("Microsoft-Windows-Sysmon/Operational") }
    if ($selector.FindName('ChkFirewall').IsChecked)   { $script:selectedLogs.Add("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall") }
    if ($selector.FindName('ChkPowerShell').IsChecked) { $script:selectedLogs.Add("Microsoft-Windows-PowerShell/Operational") }
    $selector.Close()
})
$selector.FindName('BtnManual').Add_Click({
    $script:openOfflineOnStart = $true
    $selector.Close()
})
$selector.ShowDialog() | Out-Null

# ==============================================================================
# 4. UI: MAIN MDE-STYLE EDR WORKSPACE
# ==============================================================================
$mainXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Multi-Source EDR Visualizer - Ultimate Edition v4.0" Height="920" Width="1620"
        WindowStartupLocation="CenterScreen" Background="{DynamicResource BgPrimary}">
    <Window.Resources>
        <SolidColorBrush x:Key="BgPrimary" Color="#FFFFFF"/>
        <SolidColorBrush x:Key="BgSecondary" Color="#F6F8FA"/>
        <SolidColorBrush x:Key="BgCard" Color="#FFFFFF"/>
        <SolidColorBrush x:Key="BorderBrushMain" Color="#D0D7DE"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#1F2328"/>
        <SolidColorBrush x:Key="TextMuted" Color="#57606A"/>
        <SolidColorBrush x:Key="RowAlertBg" Color="#FFF1F0"/>
        <SolidColorBrush x:Key="RowFlagBg" Color="#FFFBE6"/>
        <SolidColorBrush x:Key="AccentBlue" Color="#0078D4"/>
    </Window.Resources>

    <Grid>
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- TOP COMMAND BAR (MDE Style) -->
        <Border Grid.Row="0" Background="{DynamicResource BgSecondary}" BorderBrush="{DynamicResource BorderBrushMain}" BorderThickness="0,0,0,1" Padding="12,8">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center">
                    <Button x:Name="BtnLoad" Content="📂 Add Log File" Padding="10,5" Margin="0,0,8,0" Background="{DynamicResource AccentBlue}" Foreground="White" BorderThickness="0" FontWeight="SemiBold"/>
                    <Button x:Name="BtnClear" Content="🗑️ Clear" Padding="10,5" Margin="0,0,12,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>

                    <ToggleButton x:Name="BtnQuickAlerts" Content="⚠️ Alerts Only" Padding="10,5" Margin="0,0,8,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                    <ToggleButton x:Name="BtnQuickFlagged" Content="⚑ Flagged Only" Padding="10,5" Margin="0,0,12,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>

                    <TextBox x:Name="TbQuickSearch" Width="260" Padding="6,5" Margin="0,0,6,0" ToolTip="Instant search across Process, Command Line, IP, DNS, User..." Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                    <Button x:Name="BtnQuickSearch" Content="🔍 Search" Padding="10,5" Margin="0,0,12,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                </StackPanel>

                <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                    <Button x:Name="BtnExportHtml" Content="🌐 HTML Report" Padding="10,5" Margin="0,0,6,0" Background="#1A7F37" Foreground="White" BorderThickness="0"/>
                    <Button x:Name="BtnSaveCSV" Content="💾 CSV" Padding="8,5" Margin="0,0,6,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                    <Button x:Name="BtnSaveJSON" Content="💾 JSON" Padding="8,5" Margin="0,0,10,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                    <ToggleButton x:Name="BtnToggleTheme" Content="🌙 Dark" Padding="10,5" Margin="0,0,8,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                    <ToggleButton x:Name="BtnToggleFilters" Content="⧩ Filters" IsChecked="True" Padding="10,5" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}" FontWeight="SemiBold"/>
                </StackPanel>
            </Grid>
        </Border>

        <!-- LOADING PROGRESS BAR -->
        <ProgressBar x:Name="PbLoading" Grid.Row="1" Height="4" IsIndeterminate="True" Visibility="Collapsed" Foreground="#0078D4" Background="Transparent" BorderThickness="0"/>

        <!-- MAIN WORKSPACE: TIMELINE GRID + COLLAPSIBLE MDE FILTER DRAWER -->
        <Grid Grid.Row="2">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition x:Name="ColFilterDrawer" Width="280"/>
            </Grid.ColumnDefinitions>

            <!-- EVENT TIMELINE DATAGRID -->
            <DataGrid x:Name="GridEvents" Grid.Column="0" AutoGenerateColumns="False"
                      IsReadOnly="True" SelectionUnit="FullRow" SelectionMode="Single"
                      Background="{DynamicResource BgPrimary}" Foreground="{DynamicResource TextPrimary}"
                      RowBackground="{DynamicResource BgPrimary}" AlternatingRowBackground="{DynamicResource BgSecondary}"
                      GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="{DynamicResource BorderBrushMain}"
                      BorderThickness="0" FontFamily="Segoe UI" FontSize="12"
                      EnableRowVirtualization="True" EnableColumnVirtualization="True"
                      VirtualizingPanel.IsVirtualizing="True" VirtualizingPanel.VirtualizationMode="Recycling">
                <DataGrid.RowStyle>
                    <Style TargetType="DataGridRow">
                        <Style.Triggers>
                            <DataTrigger Binding="{Binding FlagGlyph}" Value="⚑">
                                <Setter Property="Background" Value="{DynamicResource RowFlagBg}"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding HasAlert}" Value="True">
                                <Setter Property="Background" Value="{DynamicResource RowAlertBg}"/>
                            </DataTrigger>
                        </Style.Triggers>
                    </Style>
                </DataGrid.RowStyle>
                <DataGrid.ContextMenu>
                    <ContextMenu>
                        <MenuItem x:Name="MiToggleFlag" Header="⚑ Toggle Event Flag (F)" />
                        <MenuItem x:Name="MiPivot" Header="🧬 Pivot Full Execution Chain (Ancestors &amp; Descendants)" />
                        <MenuItem x:Name="MiResetPivot" Header="↩️ Reset Pivot / Show All" />
                        <Separator />
                        <MenuItem x:Name="MiVT_ApiHash" Header="🛡️ Check Hash Reputation (VirusTotal API)" />
                        <MenuItem x:Name="MiVT_ApiIP" Header="🛡️ Check Dest IP Reputation (VirusTotal API)" />
                        <MenuItem x:Name="MiVT_ApiDNS" Header="🛡️ Check DNS Reputation (VirusTotal API)" />
                        <Separator />
                        <MenuItem x:Name="MiVT_Hash" Header="🌐 Open Hash in VirusTotal Browser" />
                        <MenuItem x:Name="MiVT_IP" Header="🌐 Open IP in VirusTotal Browser" />
                        <MenuItem x:Name="MiVT_DNS" Header="🌐 Open DNS in VirusTotal Browser" />
                    </ContextMenu>
                </DataGrid.ContextMenu>
                <DataGrid.Columns>
                    <DataGridTextColumn Header="Flag" Binding="{Binding FlagGlyph}" Width="42"/>
                    <DataGridTextColumn Header="Event Time" Binding="{Binding Time}" Width="155" SortMemberPath="RawDate" FontFamily="Consolas"/>
                    <DataGridTextColumn Header="Action Type" Binding="{Binding ActionType}" Width="145" FontWeight="SemiBold"/>
                    <DataGridTextColumn Header="Alert" Binding="{Binding AlertBadge}" Width="170" Foreground="#CF222E" FontWeight="SemiBold"/>
                    <DataGridTextColumn Header="Group" Binding="{Binding EventGroup}" Width="95"/>
                    <DataGridTextColumn Header="User" Binding="{Binding User}" Width="115"/>
                    <DataGridTextColumn Header="VT Intel" Binding="{Binding VTReputation}" Width="90" FontFamily="Consolas"/>
                    <DataGridTextColumn Header="Dest IP" Binding="{Binding DestIP}" Width="110" FontFamily="Consolas"/>
                    <DataGridTextColumn Header="DNS Query" Binding="{Binding DNSQuery}" Width="140" FontFamily="Consolas"/>
                    <DataGridTextColumn Header="Process Tree &amp; Telemetry" Binding="{Binding ActivityTree}" Width="*" FontFamily="Consolas"/>
                </DataGrid.Columns>
            </DataGrid>

            <!-- RIGHT-HAND COLLAPSIBLE FILTER DRAWER (MDE Style) -->
            <Border x:Name="FilterDrawer" Grid.Column="1" Background="{DynamicResource BgSecondary}" BorderBrush="{DynamicResource BorderBrushMain}" BorderThickness="1,0,0,0" Padding="14">
                <ScrollViewer VerticalScrollBarVisibility="Auto">
                    <StackPanel>
                        <TextBlock Text="Filters" FontSize="16" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,0,0,12"/>

                        <TextBlock Text="Event Group" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,4,0,6"/>
                        <CheckBox x:Name="ChkGrpProcess" Content="Process events" IsChecked="True" Foreground="{DynamicResource TextPrimary}" Margin="0,2"/>
                        <CheckBox x:Name="ChkGrpNetwork" Content="Network &amp; DNS events" IsChecked="True" Foreground="{DynamicResource TextPrimary}" Margin="0,2"/>
                        <CheckBox x:Name="ChkGrpFirewall" Content="Firewall &amp; WFP events" IsChecked="True" Foreground="{DynamicResource TextPrimary}" Margin="0,2"/>
                        <CheckBox x:Name="ChkGrpPowerShell" Content="PowerShell script events" IsChecked="True" Foreground="{DynamicResource TextPrimary}" Margin="0,2"/>
                        <CheckBox x:Name="ChkGrpFileReg" Content="File &amp; Registry events" IsChecked="True" Foreground="{DynamicResource TextPrimary}" Margin="0,2"/>
                        <CheckBox x:Name="ChkGrpDefender" Content="Antivirus / Defender events" IsChecked="True" Foreground="{DynamicResource TextPrimary}" Margin="0,2"/>
                        <CheckBox x:Name="ChkGrpSecurity" Content="Security &amp; Logon events" IsChecked="True" Foreground="{DynamicResource TextPrimary}" Margin="0,2,0,12"/>

                        <TextBlock Text="Exclude Empty (N/A)" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,4,0,6"/>
                        <WrapPanel Margin="0,0,0,12">
                            <CheckBox x:Name="ChkHideNaUser" Content="User" Foreground="{DynamicResource TextPrimary}" Margin="0,0,12,4"/>
                            <CheckBox x:Name="ChkHideNaHash" Content="Hash" Foreground="{DynamicResource TextPrimary}" Margin="0,0,12,4"/>
                            <CheckBox x:Name="ChkHideNaIp" Content="Dest IP" Foreground="{DynamicResource TextPrimary}" Margin="0,0,12,4"/>
                            <CheckBox x:Name="ChkHideNaDns" Content="DNS" Foreground="{DynamicResource TextPrimary}" Margin="0,0,12,4"/>
                        </WrapPanel>

                        <TextBlock Text="Field Criteria" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,4,0,6"/>
                        <TextBlock Text="User" FontSize="11" Foreground="{DynamicResource TextMuted}"/>
                        <TextBox x:Name="TbUserFilt" Margin="0,2,0,8" Padding="4" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}"/>

                        <TextBlock Text="Event ID" FontSize="11" Foreground="{DynamicResource TextMuted}"/>
                        <TextBox x:Name="TbIdFilt" Margin="0,2,0,8" Padding="4" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}"/>

                        <TextBlock Text="SHA256 Hash" FontSize="11" Foreground="{DynamicResource TextMuted}"/>
                        <TextBox x:Name="TbHashFilt" Margin="0,2,0,8" Padding="4" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}"/>

                        <TextBlock Text="Destination IP / Port" FontSize="11" Foreground="{DynamicResource TextMuted}"/>
                        <Grid Margin="0,2,0,8">
                            <Grid.ColumnDefinitions><ColumnDefinition Width="2*"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                            <TextBox x:Name="TbIpFilt" Grid.Column="0" Margin="0,0,4,0" Padding="4" ToolTip="IP" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}"/>
                            <TextBox x:Name="TbPortFilt" Grid.Column="1" Padding="4" ToolTip="Port" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}"/>
                        </Grid>

                        <TextBlock Text="DNS Query" FontSize="11" Foreground="{DynamicResource TextMuted}"/>
                        <TextBox x:Name="TbDnsFilt" Margin="0,2,0,8" Padding="4" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}"/>

                        <TextBlock Text="Date Range" FontSize="11" Foreground="{DynamicResource TextMuted}"/>
                        <DatePicker x:Name="DpStart" Margin="0,2,0,4"/>
                        <DatePicker x:Name="DpEnd" Margin="0,0,0,14"/>

                        <UniformGrid Columns="2">
                            <Button x:Name="BtnApply" Content="Apply Filters" Height="32" Margin="0,0,4,0" Background="#0078D4" Foreground="White" BorderThickness="0" FontWeight="SemiBold"/>
                            <Button x:Name="BtnClearFilter" Content="Reset All" Height="32" Margin="4,0,0,0" Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                        </UniformGrid>
                    </StackPanel>
                </ScrollViewer>
            </Border>
        </Grid>

        <!-- BOTTOM EVENT INSPECTOR PANE (Untruncated ScriptBlock / CommandLine / XML) -->
        <Expander Grid.Row="3" Header="Event Inspector (Full Command Line / Script Block / Process Lineage)" IsExpanded="True"
                  Background="{DynamicResource BgSecondary}" Foreground="{DynamicResource TextPrimary}"
                  BorderBrush="{DynamicResource BorderBrushMain}" BorderThickness="0,1,0,0" Padding="8,4">
            <Grid Height="145" Margin="4">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="360"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <TextBox x:Name="TxtInspectorMeta" Grid.Column="0" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                         FontFamily="Consolas" FontSize="11" Margin="0,0,8,0" Padding="6"
                         Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
                <TextBox x:Name="TxtInspectorPayload" Grid.Column="1" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                         FontFamily="Consolas" FontSize="11" Padding="6"
                         Background="{DynamicResource BgCard}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource BorderBrushMain}"/>
            </Grid>
        </Expander>

        <!-- STATUS BAR -->
        <StatusBar Grid.Row="4" Background="{DynamicResource BgSecondary}" Foreground="{DynamicResource TextMuted}">
            <StatusBarItem><TextBlock x:Name="TxtStatus" Text="Ready"/></StatusBarItem>
        </StatusBar>
    </Grid>
</Window>
"@

$window = [Windows.Markup.XamlReader]::Load([System.Xml.XmlNodeReader]::new([xml]$mainXaml))
$grid = $window.FindName('GridEvents')
$txtStatus = $window.FindName('TxtStatus')
$pbLoading = $window.FindName('PbLoading')
$script:RawData = [System.Collections.Generic.List[object]]::new()
$script:PivotedData = $null

# ==============================================================================
# 5. ASYNC INGESTION, FILTERING, THEME & TRIAGE HANDLERS
# ==============================================================================
function Start-AsyncLogLoad {
    param(
        [string]$FilePath = $null,
        [string[]]$LogChannels = @(),
        [bool]$Append = $false
    )

    $pbLoading.Visibility = "Visible"
    $txtStatus.Text = if ($FilePath) { "Parsing $FilePath in background..." } else { "Collecting live telemetry in background..." }

    $ps = [powershell]::Create()
    [void]$ps.AddScript($script:ParserDefinitions)
    [void]$ps.AddScript({
        param($p, $logs)
        Get-CombinedEDREvents -Path $p -LiveLogs $logs
    })
    [void]$ps.AddArgument($FilePath)
    [void]$ps.AddArgument($LogChannels)

    $handle = $ps.BeginInvoke()
    $timer = [System.Windows.Threading.DispatcherTimer]::new()
    $timer.Interval = [TimeSpan]::FromMilliseconds(120)
    $timer.Tag = @{
        PS        = $ps
        Handle    = $handle
        Append    = $Append
        PbLoading = $pbLoading
        TxtStatus = $txtStatus
    }
    $timer.Add_Tick({
        param($sender, $args)
        $ctx = $sender.Tag
        if ($ctx.Handle.IsCompleted) {
            $sender.Stop()
            try {
                $results = $ctx.PS.EndInvoke($ctx.Handle)
                if (-not $ctx.Append) { $script:RawData.Clear() }
                if ($results) {
                    foreach ($batch in $results) {
                        if ($batch -is [System.Collections.IEnumerable] -and -not ($batch -is [pscustomobject])) {
                            foreach ($item in $batch) { $script:RawData.Add($item) }
                        } elseif ($null -ne $batch) {
                            $script:RawData.Add($batch)
                        }
                    }
                }
                $script:PivotedData = $null
                Invoke-ApplyFilters
                $alertCount = ($script:RawData | Where-Object { $_.AlertReason }).Count
                $ctx.TxtStatus.Text = "Loaded $($script:RawData.Count) events ($alertCount behavioral alerts detected)."
            } catch {
                $ctx.TxtStatus.Text = "Error loading events: $($_.Exception.Message)"
            } finally {
                $ctx.PbLoading.Visibility = "Collapsed"
                $ctx.PS.Dispose()
            }
        }
    })
    $timer.Start()
}

function Invoke-ApplyFilters {
    $sourceData = if ($null -ne $script:PivotedData) { $script:PivotedData } else { $script:RawData }

    $onlyAlerts  = [bool]$window.FindName('BtnQuickAlerts').IsChecked
    $onlyFlagged = [bool]$window.FindName('BtnQuickFlagged').IsChecked
    $quickSearch = $window.FindName('TbQuickSearch').Text

    $allowedGroups = [System.Collections.Generic.HashSet[string]]::new()
    if ($window.FindName('ChkGrpProcess').IsChecked)    { [void]$allowedGroups.Add("Process") }
    if ($window.FindName('ChkGrpNetwork').IsChecked)    { [void]$allowedGroups.Add("Network") }
    if ($window.FindName('ChkGrpFirewall').IsChecked)   { [void]$allowedGroups.Add("Firewall") }
    if ($window.FindName('ChkGrpPowerShell').IsChecked) { [void]$allowedGroups.Add("PowerShell") }
    if ($window.FindName('ChkGrpFileReg').IsChecked)    { [void]$allowedGroups.Add("File & Registry") }
    if ($window.FindName('ChkGrpDefender').IsChecked)   { [void]$allowedGroups.Add("Defender") }
    if ($window.FindName('ChkGrpSecurity').IsChecked)   { [void]$allowedGroups.Add("Security"); [void]$allowedGroups.Add("Other") }

    $uFilt    = $window.FindName('TbUserFilt').Text
    $iFilt    = $window.FindName('TbIdFilt').Text
    $hFilt    = $window.FindName('TbHashFilt').Text
    $ipFilt   = $window.FindName('TbIpFilt').Text
    $portFilt = $window.FindName('TbPortFilt').Text
    $dnsFilt  = $window.FindName('TbDnsFilt').Text
    $start    = $window.FindName('DpStart').SelectedDate
    $end      = $window.FindName('DpEnd').SelectedDate

    $hideNaUser = [bool]$window.FindName('ChkHideNaUser').IsChecked
    $hideNaHash = [bool]$window.FindName('ChkHideNaHash').IsChecked
    $hideNaIp   = [bool]$window.FindName('ChkHideNaIp').IsChecked
    $hideNaDns  = [bool]$window.FindName('ChkHideNaDns').IsChecked

    $filtered = [System.Collections.Generic.List[object]]::new()
    foreach ($ev in $sourceData) {
        if (-not $allowedGroups.Contains($ev.EventGroup)) { continue }
        if ($onlyAlerts -and [string]::IsNullOrEmpty($ev.AlertReason)) { continue }
        if ($onlyFlagged -and -not $ev.IsFlagged) { continue }
        if ($hideNaUser -and $ev.User -eq "N/A") { continue }
        if ($hideNaHash -and $ev.Hash -eq "N/A") { continue }
        if ($hideNaIp   -and $ev.DestIP -eq "N/A") { continue }
        if ($hideNaDns  -and $ev.DNSQuery -eq "N/A") { continue }
        if (-not [string]::IsNullOrWhiteSpace($uFilt)    -and $ev.User -notlike "*$uFilt*") { continue }
        if (-not [string]::IsNullOrWhiteSpace($iFilt)    -and $ev.EventID -ne $iFilt.Trim()) { continue }
        if (-not [string]::IsNullOrWhiteSpace($hFilt)    -and $ev.Hash -notlike "*$hFilt*") { continue }
        if (-not [string]::IsNullOrWhiteSpace($ipFilt)   -and $ev.DestIP -notlike "*$ipFilt*") { continue }
        if (-not [string]::IsNullOrWhiteSpace($portFilt) -and $ev.Details -notlike "*:$portFilt*") { continue }
        if (-not [string]::IsNullOrWhiteSpace($dnsFilt)  -and $ev.DNSQuery -notlike "*$dnsFilt*") { continue }
        if ($null -ne $start -and $ev.TimeCreated -lt $start) { continue }
        if ($null -ne $end   -and $ev.TimeCreated -gt $end.AddDays(1)) { continue }
        if (-not [string]::IsNullOrWhiteSpace($quickSearch)) {
            if ($ev.FullPayload -notlike "*$quickSearch*" -and
                $ev.Image -notlike "*$quickSearch*" -and
                $ev.DestIP -notlike "*$quickSearch*" -and
                $ev.DNSQuery -notlike "*$quickSearch*" -and
                $ev.User -notlike "*$quickSearch*") { continue }
        }
        $filtered.Add($ev)
    }

    $grid.ItemsSource = Get-EDRTreeView -Events $filtered
    $txtStatus.Text = "Showing $($filtered.Count) of $($sourceData.Count) events."
}

# --- EVENT INSPECTOR SELECTION ---
$grid.Add_SelectionChanged({
    $sel = $grid.SelectedItem
    if ($null -eq $sel -or $null -eq $sel.SourceRef) { return }
    $src = $sel.SourceRef
    $window.FindName('TxtInspectorMeta').Text = @(
        "Timestamp : $($sel.Time)"
        "Action    : $($src.ActionType) (ID: $($src.EventID) | $($src.LogType))"
        "Image     : $($src.Image)"
        "Parent    : $($src.ParentImage)"
        "User      : $($src.User)"
        "PGUID     : $($src.PGUID)"
        "PPGUID    : $($src.PPGUID)"
        "SHA256    : $($src.Hash)"
        "Alert     : $(if ($src.AlertReason) { $src.AlertReason } else { 'None' })"
    ) -join "`r`n"
    $window.FindName('TxtInspectorPayload').Text = $src.FullPayload
})

# --- FLAG TOGGLING (Context Menu + 'F' Key) ---
function Toggle-SelectedEventFlag {
    $sel = $grid.SelectedItem
    if ($null -eq $sel -or $null -eq $sel.SourceRef) { return }
    $sel.SourceRef.IsFlagged = -not $sel.SourceRef.IsFlagged
    $sel.FlagGlyph = if ($sel.SourceRef.IsFlagged) { "⚑" } else { "⚐" }
    $grid.Items.Refresh()
}
$window.FindName('MiToggleFlag').Add_Click({ Toggle-SelectedEventFlag })
$grid.Add_KeyDown({
    if ($_.Key -eq "F") { Toggle-SelectedEventFlag }
})

# --- FULL-CHAIN PIVOT ---
$window.FindName('MiPivot').Add_Click({
    $sel = $grid.SelectedItem
    if ($null -ne $sel -and $sel.PGUID) {
        $script:PivotedData = Get-FullProcessChain -AllEvents $script:RawData -TargetPGUID $sel.PGUID
        Invoke-ApplyFilters
        $txtStatus.Text = "Pivoted on full execution chain for PGUID $($sel.PGUID) ($($script:PivotedData.Count) related events)."
    } else {
        [System.Windows.MessageBox]::Show("Selected event does not have a Process GUID to pivot on.", "Process Pivot", 0, 48)
    }
})
$window.FindName('MiResetPivot').Add_Click({
    $script:PivotedData = $null
    Invoke-ApplyFilters
})

# --- ON-DEMAND VIRUSTOTAL v3 API ENRICHMENT ---
function Invoke-VirusTotalApiLookup {
    param([ValidateSet("files","ip_addresses","domains")][string]$Endpoint, [string]$Indicator)

    $sel = $grid.SelectedItem
    if ($null -eq $sel -or [string]::IsNullOrWhiteSpace($Indicator) -or $Indicator -in @("N/A","Local")) {
        [System.Windows.MessageBox]::Show("No valid indicator available on the selected row.", "VirusTotal API", 0, 48)
        return
    }
    if ([string]::IsNullOrWhiteSpace($script:VT_API_KEY) -or $script:VT_API_KEY -eq "YOUR_API_KEY_HERE") {
        [System.Windows.MessageBox]::Show("Set `$script:VT_API_KEY at the top of the script to use inline API lookups.", "VirusTotal API Key Missing", 0, 48)
        return
    }

    $txtStatus.Text = "Querying VirusTotal API for $Indicator..."
    $apiKey = $script:VT_API_KEY
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($ep, $ioc, $key)
        $headers = @{ "x-apikey" = $key }
        $resp = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/$ep/$ioc" -Headers $headers -Method Get -TimeoutSec 15
        $stats = $resp.data.attributes.last_analysis_stats
        $mal = [int]$stats.malicious
        $tot = $mal + [int]$stats.undetected + [int]$stats.suspicious + [int]$stats.harmless
        return @{ Malicious = $mal; Total = $tot }
    })
    [void]$ps.AddArgument($Endpoint)
    [void]$ps.AddArgument($Indicator)
    [void]$ps.AddArgument($apiKey)

    $handle = $ps.BeginInvoke()
    $timer = [System.Windows.Threading.DispatcherTimer]::new()
    $timer.Interval = [TimeSpan]::FromMilliseconds(150)
    $timer.Tag = @{
        PS        = $ps
        Handle    = $handle
        Row       = $sel
        Grid      = $grid
        Indicator = $Indicator
        TxtStatus = $txtStatus
    }
    $timer.Add_Tick({
        param($sender, $args)
        $ctx = $sender.Tag
        if ($ctx.Handle.IsCompleted) {
            $sender.Stop()
            try {
                $res = $ctx.PS.EndInvoke($ctx.Handle)[0]
                $label = if ($res.Malicious -gt 0) { "🚨 $($res.Malicious)/$($res.Total)" } else { "✅ 0/$($res.Total)" }
                $ctx.Row.SourceRef.VTReputation = $label
                $ctx.Row.VTReputation = $label
                if ($res.Malicious -gt 0) {
                    $ctx.Row.SourceRef.IsFlagged = $true
                    $ctx.Row.FlagGlyph = "⚑"
                }
                $ctx.Grid.Items.Refresh()
                $ctx.TxtStatus.Text = "VT Result for $($ctx.Indicator)`: $label"
            } catch {
                $ctx.TxtStatus.Text = "VT API error: $($_.Exception.Message)"
            } finally {
                $ctx.PS.Dispose()
            }
        }
    })
    $timer.Start()
}

$window.FindName('MiVT_ApiHash').Add_Click({ Invoke-VirusTotalApiLookup -Endpoint "files" -Indicator $grid.SelectedItem.Hash })
$window.FindName('MiVT_ApiIP').Add_Click({ Invoke-VirusTotalApiLookup -Endpoint "ip_addresses" -Indicator $grid.SelectedItem.DestIP })
$window.FindName('MiVT_ApiDNS').Add_Click({ Invoke-VirusTotalApiLookup -Endpoint "domains" -Indicator $grid.SelectedItem.DNSQuery })

$window.FindName('MiVT_Hash').Add_Click({
    if ($grid.SelectedItem.Hash -and $grid.SelectedItem.Hash -ne "N/A") { Start-Process "https://www.virustotal.com/gui/file/$($grid.SelectedItem.Hash)" }
})
$window.FindName('MiVT_IP').Add_Click({
    if ($grid.SelectedItem.DestIP -and $grid.SelectedItem.DestIP -notin @("N/A","Local")) { Start-Process "https://www.virustotal.com/gui/ip-address/$($grid.SelectedItem.DestIP)" }
})
$window.FindName('MiVT_DNS').Add_Click({
    if ($grid.SelectedItem.DNSQuery -and $grid.SelectedItem.DNSQuery -ne "N/A") { Start-Process "https://www.virustotal.com/gui/domain/$($grid.SelectedItem.DNSQuery)" }
})

# --- FILTER DRAWER & THEME TOGGLES ---
$window.FindName('BtnToggleFilters').Add_Click({
    $drawer = $window.FindName('FilterDrawer')
    $col = $window.FindName('ColFilterDrawer')
    if ($window.FindName('BtnToggleFilters').IsChecked) {
        $drawer.Visibility = "Visible"
        $col.Width = [System.Windows.GridLength]::new(280)
    } else {
        $drawer.Visibility = "Collapsed"
        $col.Width = [System.Windows.GridLength]::new(0)
    }
})

$window.FindName('BtnToggleTheme').Add_Click({
    $isDark = [bool]$window.FindName('BtnToggleTheme').IsChecked
    $res = $window.Resources
    if ($isDark) {
        $window.FindName('BtnToggleTheme').Content = "☀️ Light"
        $res["BgPrimary"].Color       = [System.Windows.Media.ColorConverter]::ConvertFromString("#0D1117")
        $res["BgSecondary"].Color     = [System.Windows.Media.ColorConverter]::ConvertFromString("#161B22")
        $res["BgCard"].Color          = [System.Windows.Media.ColorConverter]::ConvertFromString("#21262D")
        $res["BorderBrushMain"].Color = [System.Windows.Media.ColorConverter]::ConvertFromString("#30363D")
        $res["TextPrimary"].Color     = [System.Windows.Media.ColorConverter]::ConvertFromString("#E6EDF3")
        $res["TextMuted"].Color       = [System.Windows.Media.ColorConverter]::ConvertFromString("#8B949E")
        $res["RowFlagBg"].Color       = [System.Windows.Media.ColorConverter]::ConvertFromString("#2D2410")
        $res["RowAlertBg"].Color      = [System.Windows.Media.ColorConverter]::ConvertFromString("#361719")
    } else {
        $window.FindName('BtnToggleTheme').Content = "🌙 Dark"
        $res["BgPrimary"].Color       = [System.Windows.Media.ColorConverter]::ConvertFromString("#FFFFFF")
        $res["BgSecondary"].Color     = [System.Windows.Media.ColorConverter]::ConvertFromString("#F6F8FA")
        $res["BgCard"].Color          = [System.Windows.Media.ColorConverter]::ConvertFromString("#FFFFFF")
        $res["BorderBrushMain"].Color = [System.Windows.Media.ColorConverter]::ConvertFromString("#D0D7DE")
        $res["TextPrimary"].Color     = [System.Windows.Media.ColorConverter]::ConvertFromString("#1F2328")
        $res["TextMuted"].Color       = [System.Windows.Media.ColorConverter]::ConvertFromString("#57606A")
        $res["RowFlagBg"].Color       = [System.Windows.Media.ColorConverter]::ConvertFromString("#FFFBE6")
        $res["RowAlertBg"].Color      = [System.Windows.Media.ColorConverter]::ConvertFromString("#FFF1F0")
    }
})

# --- TOOLBAR & FILTER BUTTON WIRING ---
$window.FindName('BtnApply').Add_Click({ Invoke-ApplyFilters })
$window.FindName('BtnQuickSearch').Add_Click({ Invoke-ApplyFilters })
$window.FindName('BtnQuickAlerts').Add_Click({ Invoke-ApplyFilters })
$window.FindName('BtnQuickFlagged').Add_Click({ Invoke-ApplyFilters })
$window.FindName('TbQuickSearch').Add_KeyDown({ if ($_.Key -eq "Return") { Invoke-ApplyFilters } })

$window.FindName('BtnClearFilter').Add_Click({
    $script:PivotedData = $null
    foreach ($cb in @('ChkGrpProcess','ChkGrpNetwork','ChkGrpFirewall','ChkGrpPowerShell','ChkGrpFileReg','ChkGrpDefender','ChkGrpSecurity')) {
        $window.FindName($cb).IsChecked = $true
    }
    foreach ($cb in @('ChkHideNaUser','ChkHideNaHash','ChkHideNaIp','ChkHideNaDns')) {
        $window.FindName($cb).IsChecked = $false
    }
    foreach ($tb in @('TbUserFilt','TbIdFilt','TbHashFilt','TbIpFilt','TbPortFilt','TbDnsFilt','TbQuickSearch')) {
        $window.FindName($tb).Text = ""
    }
    $window.FindName('DpStart').SelectedDate = $null
    $window.FindName('DpEnd').SelectedDate = $null
    $window.FindName('BtnQuickAlerts').IsChecked = $false
    $window.FindName('BtnQuickFlagged').IsChecked = $false
    Invoke-ApplyFilters
})

$window.FindName('BtnLoad').Add_Click({
    $dlg = [Microsoft.Win32.OpenFileDialog]::new()
    $dlg.Filter = "Log and Event Files (*.evtx;*.xml;*.log)|*.evtx;*.xml;*.log|All Files (*.*)|*.*"
    if ($dlg.ShowDialog()) {
        Start-AsyncLogLoad -FilePath $dlg.FileName -Append ($script:RawData.Count -gt 0)
    }
})

$window.FindName('BtnClear').Add_Click({
    $script:RawData.Clear()
    $script:PivotedData = $null
    $grid.ItemsSource = $null
    $window.FindName('TxtInspectorMeta').Text = ""
    $window.FindName('TxtInspectorPayload').Text = ""
    $txtStatus.Text = "All logs cleared."
})

$window.FindName('BtnExportHtml').Add_Click({
    if ($null -eq $grid.ItemsSource) { return }
    $dlg = [Microsoft.Win32.SaveFileDialog]::new()
    $dlg.Filter = "HTML Files (*.html)|*.html"
    $dlg.FileName = "EDR_Investigation_$(Get-Date -Format 'yyyyMMdd_HHmm').html"
    if ($dlg.ShowDialog()) {
        $html = ConvertTo-HtmlReport -DataItems $grid.ItemsSource
        Set-Content -Path $dlg.FileName -Value $html -Encoding UTF8
        Start-Process $dlg.FileName
        $txtStatus.Text = "Exported HTML report to $($dlg.FileName)"
    }
})

$window.FindName('BtnSaveCSV').Add_Click({
    if ($null -eq $grid.ItemsSource) { return }
    $dlg = [Microsoft.Win32.SaveFileDialog]::new()
    $dlg.Filter = "CSV Files (*.csv)|*.csv"
    if ($dlg.ShowDialog()) {
        $grid.ItemsSource | Select-Object FlagGlyph, Time, ActionType, AlertBadge, EventGroup, LogType, User, EventID, VTReputation, Hash, DestIP, DNSQuery, ActivityTree |
            Export-Csv -Path $dlg.FileName -NoTypeInformation
        $txtStatus.Text = "Exported CSV successfully."
    }
})

$window.FindName('BtnSaveJSON').Add_Click({
    if ($null -eq $grid.ItemsSource) { return }
    $dlg = [Microsoft.Win32.SaveFileDialog]::new()
    $dlg.Filter = "JSON Files (*.json)|*.json"
    if ($dlg.ShowDialog()) {
        $grid.ItemsSource | Select-Object FlagGlyph, Time, ActionType, AlertBadge, EventGroup, LogType, User, EventID, VTReputation, Hash, DestIP, DNSQuery, ActivityTree |
            ConvertTo-Json -Depth 3 | Set-Content -Path $dlg.FileName -Encoding UTF8
        $txtStatus.Text = "Exported JSON successfully."
    }
})

# Trigger initial load once window renders
$window.Add_ContentRendered({
    if ($script:selectedLogs.Count -gt 0) {
        Start-AsyncLogLoad -LogChannels $script:selectedLogs.ToArray() -Append $false
    } elseif ($script:openOfflineOnStart) {
        $dlg = [Microsoft.Win32.OpenFileDialog]::new()
        $dlg.Filter = "Log and Event Files (*.evtx;*.xml;*.log)|*.evtx;*.xml;*.log|All Files (*.*)|*.*"
        if ($dlg.ShowDialog()) {
            Start-AsyncLogLoad -FilePath $dlg.FileName -Append $false
        }
    }
})

$window.ShowDialog() | Out-Null
