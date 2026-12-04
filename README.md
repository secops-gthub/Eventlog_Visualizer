# Multi-Source EDR Visualizer (Ultimate Edition v4.0)

A portable, workstation-native Digital Forensics and Incident Response (DFIR) and threat-hunting tool built in PowerShell 7+. It reconstructs raw Windows Event Logs, Sysmon telemetry, PowerShell script blocks, and firewall logs into an interactive, Microsoft Defender-style process timeline.

## Key Features

### MDE-Inspired Triage Workspace
* **Collapsible Filter Drawer:** Multi-select **Event Group** checkboxes (`Process`, `Network & DNS`, `Firewall & WFP`, `PowerShell`, `File & Registry`, `Defender`, `Security`) paired with instant keyword and IOC filtering.
* **Event Flagging & Investigation State:** Press `F` or right-click any row to flag suspicious events (`⚑`), filter down to **Flagged Only**, and carry flags into HTML, CSV, and JSON reports.
* **Untruncated Event Inspector:** Selecting any row displays full PowerShell `ScriptBlockText` (ID 4104), complete command lines, parent process paths, and PGUID lineage in the bottom inspector pane.
* **Light & Dark Themes:** Toggle seamlessly between a clean Microsoft 365 light theme and an analyst dark mode.

### Behavioral Alerting & Full-Chain Process Pivot
* **Automated Behavioral Tagging:** Automatically flags and highlights high-risk behaviors—including Office applications spawning shells, encoded/obfuscated PowerShell commands, binaries executing from `\Temp\` or `\Users\Public\`, LSASS process access, remote thread injection, persistence creation, and local user creation.
* **Full-Chain Execution Pivot:** Right-click any process to trace its entire ancestry (walking up `PPGUID`) and all recursive child processes and network/file/registry events (walking down `PGUID`).

### Asynchronous Telemetry Engine & Threat Intel
* **Non-Blocking Background Ingestion:** Parses live Windows logs or offline `.evtx`, `.xml`, and W3C `pfirewall.log` files inside a background PowerShell Runspace with UI virtualization for 100,000+ events.
* **On-Demand VirusTotal v3 API Enrichment:** Right-click any SHA256 hash, Destination IP, or DNS query to fetch live detection ratios inline (`VT Intel` column) or open the indicator directly in VirusTotal.

## Supported Telemetry
* **Sysmon (`Microsoft-Windows-Sysmon/Operational`):** Process Creation (`1`), Network Connections (`3`), CreateRemoteThread (`8`), ProcessAccess (`10`), FileCreate (`11`), Registry Events (`12–14`), and DNS Queries (`22`).
* **PowerShell (`Microsoft-Windows-PowerShell/Operational`):** Script Block Logging (`4104`) and Pipeline Execution (`4103`).
* **Windows Defender (`Microsoft-Windows-Windows Defender/Operational`):** Malware/threat detections and remediation actions.
* **Windows Security (`Security`):** Logons (`4624`), Process Auditing (`4688`), Scheduled Task Creation (`4698`), Account Creation (`4720`), Group Enumeration (`4798`), Credential Reads (`5379`), and WFP Network Decisions (`5031`, `5152–5159`).
* **Windows Firewall:** Advanced Security configuration changes (`2004–2006`, `2010`, `2033`, `2052`, `2097`) and raw W3C `pfirewall.log` files.

## Requirements
* **OS:** Windows 10/11 or Windows Server 2016+.
* **PowerShell:** PowerShell 7.0 or newer (`pwsh.exe`).
* **Permissions:** Administrator privileges are required for **Live Log** collection (standard user privileges are sufficient for offline `.evtx`, `.xml`, and `.log` analysis).

## Installation & Usage

1. Download the script (e.g., `Security_logs_Visualizer.ps1`).
2. *(Optional)* Insert your **VirusTotal v3 API Key** in the `$script:VT_API_KEY` variable at the top of the script to enable inline API lookups.
3. Open **PowerShell 7 (`pwsh.exe`)** as Administrator and run:
   ```powershell
   pwsh.exe -ExecutionPolicy Bypass -File .\Security_logs_Visualizer.ps1
