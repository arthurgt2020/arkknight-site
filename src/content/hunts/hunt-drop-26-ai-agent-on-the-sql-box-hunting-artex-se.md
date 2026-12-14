---
title: "Hunt Drop 26 | AI Agent on the SQL Box: Hunting ARTEX Server Intrusions"
hypothesis: "If an ARTEX-style AI agent reached our SQL Server or Tomcat hosts, the service process will spawn shells in bursts far faster than a human types, with test strings like OKQUOTED and artx_ staging files."
attack: [T1059.001, T1059.003, T1505.001, T1105, T1059.004, T1552.005]
dataSources: ["Process events", "File events", "Network events"]
languages: [KQL, CQL]
drop: 26
risk: { likelihood: 4, impact: 4 }
status: published
date: 2026-12-09
---

Builds on [Intel Drop 68](/intel/intel-drop-68-artex-ai-intrusions-noisy-traces/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 26 | AI Agent on the SQL Box: Hunting ARTEX Server Intrusions
Builds on Intel Drop 🧠 68

## The hypothesis
If an ARTEX-style AI agent reached our SQL Server or Tomcat hosts, the service process will spawn shells in bursts far faster than a human types, with test strings like OKQUOTED and artx_ staging files.

## What to hunt
- sqlservr.exe spawning cmd.exe or PowerShell, including -EncodedCommand (T1059.001, T1059.003; T1505.001 analyst mapping)
- 40+ child commands from one parent in 10 minutes (Huntress saw 82)
- artx_* files in C:\Windows\Temp and C:\Users\Public (T1105)
- Tomcat shells reading access_log, probing /dev/tcp and asking for cloud role credentials (T1059.004; T1552.005 analyst mapping)

## Business risk
A compromised payment or database host can mean skimmed checkout data, stolen secrets and altered logs. Risk score: Likelihood 4 × Impact 4 = 16/25, CRITICAL (analyst judgement, consistent with Intel Drop 🧠 68).

## Tune & triage
Allow-list known SQL Agent and backup jobs by account and command. On a hit: isolate the host, review SQL jobs and web roots, rotate secrets and cloud role credentials, and preserve logs off-box.

**Risk: 16/25 CRITICAL** (likelihood 4 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// ============================================================
// Hunt Drop #26 - Microsoft Defender XDR Advanced Hunting (KQL)
// Builds on Intel Drop #68 (Huntress ARTEX-linked intrusions, 7 Dec 2026)
// UNTESTED in a live tenant: test and tune before use.
// Time window: 14 days (Timestamp > ago(14d)). Requires Defender for Endpoint P2 telemetry.
// Tables verified on Microsoft Learn: DeviceProcessEvents, DeviceFileEvents
// ============================================================

// ------------------------------------------------------------
// HUNT 1: SQL Server process spawning shells / encoded PowerShell, incl. command bursts
// ATT&CK: T1059.001, T1059.003 (Huntress-observed); T1505.001 (analyst mapping)
// Hypothesis: an AI agent abusing SQL Server runs many shell commands from sqlservr.exe
//   (Huntress: sqlservr.exe -> cmd.exe as SYSTEM, powershell -NoProfile -EncodedCommand,
//    test strings OKQUOTED / OKENC, echo wrappers ==EC2== / ==WEBCONFIG==).
// Expected noise: SQL Agent jobs, backup / monitoring / patching tools. Allow-list by account + command.
// ------------------------------------------------------------
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName =~ "sqlservr.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
| extend Marker = ProcessCommandLine has_any ("OKQUOTED", "OKENC", "==EC2==", "==WEBCONFIG==", "artx_")
| extend EncodedPS = ProcessCommandLine has_any ("-EncodedCommand", "-enc ", "-ec ")
| summarize Commands = count(), Markers = countif(Marker), Encoded = countif(EncodedPS),
    FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
    Samples = make_set(ProcessCommandLine, 5)
    by DeviceName, AccountName, bin(Timestamp, 10m)
| where Markers > 0 or Encoded > 0 or Commands >= 40   // 40+ commands in 10 min; Huntress saw 82
| sort by Commands desc

// ------------------------------------------------------------
// HUNT 2: Staging files named in the Huntress write-up
// ATT&CK: T1105 (staging), T1059.001
// Hypothesis: the agent drops artx_* files in C:\Windows\Temp and artx*.ps1 in C:\Users\Public.
// Expected noise: low; custom tools that happen to use an "artx" prefix.
// ------------------------------------------------------------
DeviceFileEvents
| where Timestamp > ago(14d)
| where (FolderPath startswith @"C:\Windows\Temp\" and FileName startswith "artx_")
     or (FolderPath startswith @"C:\Users\Public\" and FileName startswith "artx" and FileName endswith ".ps1")
| project Timestamp, DeviceName, ActionType, FolderPath, FileName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName

// ------------------------------------------------------------
// HUNT 3: Linux Tomcat/Java process spawning shell recon (access_log review, /dev/tcp probe, cloud role credentials)
// ATT&CK: T1059.004; T1552.005 (analyst mapping, source says AWS instance role credentials requested); T1552.001 (analyst)
// Hypothesis: Huntress saw a bash one-liner reviewing access_log*, testing TCP 9099 via /dev/tcp,
//   then a request for AWS instance role credentials, plus /tmp/zz*.jsp files.
// Expected noise: admin troubleshooting of Tomcat hosts; deploy scripts calling the metadata service.
// Requires MDE on Linux.
// ------------------------------------------------------------
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("java", "bash", "sh")
| where InitiatingProcessCommandLine has_any ("catalina", "tomcat")
| where FileName in~ ("bash", "sh", "curl", "wget")
| where ProcessCommandLine has_any ("access_log", "/dev/tcp/", "169.254.169.254", "security-credentials", "zz")
| project Timestamp, DeviceName, AccountName, InitiatingProcessCommandLine, FileName, ProcessCommandLine

// Optional: zz*.jsp / zzorig.txt dropped in /tmp (Huntress file paths)
DeviceFileEvents
| where Timestamp > ago(14d)
| where FolderPath startswith "/tmp/"
| where FileName matches regex @"^zz.*\.jsp$" or FileName == "zzorig.txt"
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine

// Proactive note: Hunt 1 (with an allow-list) could be promoted to a Defender custom detection rule
// at 40+ child shells from sqlservr.exe in 10 minutes, or any marker / encoded hit.
```

## CrowdStrike Falcon (CQL)

```
// ============================================================
// Hunt Drop #26 - CrowdStrike Falcon (CQL / Next-Gen SIEM Advanced Event Search)
// Builds on Intel Drop #68 (Huntress ARTEX-linked intrusions, 7 Dec 2026)
// UNTESTED in a live tenant: test and tune before use.
// Time window: set the time picker to the last 14 days.
// ============================================================

// ------------------------------------------------------------
// HUNT 1: sqlservr.exe -> cmd / PowerShell, command bursts and markers
// ATT&CK: T1059.001, T1059.003 (Huntress-observed); T1505.001 (analyst mapping)
// Hypothesis: AI agent abusing SQL Server runs many shell commands from sqlservr.exe.
// Expected noise: SQL Agent jobs, backup / monitoring tools. Allow-list by UserName + CommandLine.
// ------------------------------------------------------------
// 1a: marker / encoded-command hits
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^sqlservr\.exe$/i
| ImageFileName=/\\(cmd|powershell|pwsh)\.exe$/i
| CommandLine=/OKQUOTED|OKENC|==EC2==|==WEBCONFIG==|artx_|-(enc|ec|encodedcommand)\s/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine], limit=200)

// 1b: command burst (run with the time picker on a 10-minute slice, or the last 14 days to rank hosts)
// Huntress saw 82 commands in one 10-minute window; 40+ is a starting threshold. min/max/>= are UNVERIFIED in docs fetched.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^sqlservr\.exe$/i
| ImageFileName=/\\(cmd|powershell|pwsh)\.exe$/i
| groupBy([ComputerName, UserName], function=[count(as=cmds), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen)])
| cmds >= 40
| sort(cmds, order=descending, limit=100)

// ------------------------------------------------------------
// HUNT 2: ARTEX marker strings and staging file names in command lines (any host)
// ATT&CK: T1105, T1059.001
// Hypothesis: artx_* / artx*.ps1 staging and OKQUOTED / OKENC test strings.
// Expected noise: low.
// ------------------------------------------------------------
#event_simpleName=ProcessRollup2
| CommandLine=/OKQUOTED|OKENC|==EC2==|==WEBCONFIG==|artx_|\\Users\\Public\\artx/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

// Optional (UNVERIFIED event name; check it exists in your tenant): script files written
// #event_simpleName=NewScriptWritten FileName=/^artx.*\.ps1$/i
// | table([@timestamp, ComputerName, FileName, FilePath], limit=200)

// ------------------------------------------------------------
// HUNT 3: Linux Java/Tomcat -> shell recon (access_log, /dev/tcp probe, instance role credentials)
// ATT&CK: T1059.004; T1552.005 (analyst mapping); T1552.001 (analyst)
// Hypothesis: Tomcat host shows bash one-liners reading access_log*, probing /dev/tcp, requesting cloud role credentials.
// Expected noise: admin troubleshooting; deploy scripts using the metadata service.
// ------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(java|bash|sh)$/
| ImageFileName=/\/(bash|sh|curl|wget)$/
| CommandLine=/access_log|\/dev\/tcp\/|169\.254\.169\.254|security-credentials/
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

// Proactive note: Hunt 1 could be promoted to a Falcon correlation rule / custom IOA once tuned
// (sqlservr.exe -> cmd/PowerShell with 40+ in 10 min, or any marker / encoded hit).
```

Queries are untested: tune before use.

## Sources

1. Huntress (7 Dec 2026): <https://www.huntress.com/blog/detecting-artex-intrusions>
2. IT Security Guru (7 Dec 2026): <https://www.itsecurityguru.org/2026/12/07/ai-hacking-tool-linked-to-us-government-breaches-leaves-loud-fingerprints-huntress-finds/>
