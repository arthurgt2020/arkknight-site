---
title: "Hunt Drop 23 | TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills"
hypothesis: "If a developer installed a trojanised coding-agent skill, a validly signed Notepad++ updater, renamed and running from an agent skills folder, side-loads a rogue libcurl.dll and then quietly weakens Defender."
attack: [T1574.002, T1036.005, T1059.001, T1562.001, T1053.005, T1571]
dataSources: ["Process events", "Image-load events", "Network events", "Registry events"]
languages: [KQL, CQL]
drop: 23
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-02
---

Builds on [Intel Drop 56](/intel/intel-drop-56-trojanpony-ai-skills-mopsstealer/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 23 | TrojanPony: Hunting the Renamed Updater Behind Fake AI Skills
Builds on Intel Drop 🧠 56

## The hypothesis
If a developer installed a trojanised coding-agent skill, we expect a validly signed Notepad++ updater, renamed and running from an agent skills folder, to side-load a rogue libcurl.dll and then quietly weaken Defender.

## What to hunt
- Renamed signed updater run from .claude skills or plugins paths, with libcurl.dll beside it (T1574.002, T1036.005)
- Hidden PowerShell adding Defender exclusions, then gpupdate /force (T1059.001, T1562.001)
- RuntimeBroker.exe outside System32 and new tasks with Microsoft-style names (T1036.005, T1053.005)
- Outbound TCP 406/408 to rare public hosts (T1571)

## Business risk
Developer laptops hold GitHub tokens and cloud keys. One stolen token exposes source code and CI secrets, and for an MSP, possibly the repositories it manages for others.
Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH (analyst judgement, consistent with Intel Drop 🧠 56).

## Tune & triage
Allow-list genuine Notepad++ installs by path and signer; admin and Intune Defender exclusions are the main noise. On a hit: isolate, check the GitHub security log, reimage, rotate tokens from a clean device.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// HUNT DROP #23 | TrojanPony renamed signed updater / fake AI skills | builds on Intel Drop #56
// UNTESTED in a live tenant: test and tune before any production use. Window: 14 days.

// ===== Q1  Side-load: libcurl.dll loaded by a process running from an agent skills/plugins folder =====
// ATT&CK: T1574.002 DLL Side-Loading, T1036.005 Match Legitimate Name (analyst mapping; source lists none)
// Hypothesis: a validly signed Notepad++ updater (GUP.exe, renamed) is launched from ~/.claude/skills or ~/.claude/plugins and loads a rogue libcurl.dll from its own folder.
// Expected noise: legitimate Notepad++ updates (excluded by path); other tools that ship libcurl.dll inside .claude plugin folders. Analyst assumption: OriginalFileName of the updater is GUP.exe (unverified).
// Telemetry: Defender for Endpoint P2 (DeviceImageLoadEvents)
DeviceImageLoadEvents
| where Timestamp > ago(14d)
| where FileName =~ "libcurl.dll"
| where InitiatingProcessFolderPath has_any (@"\.claude\skills", @"\.claude\plugins")
    or (InitiatingProcessVersionInfoOriginalFileName =~ "GUP.exe"
        and InitiatingProcessFolderPath !has @"\Notepad++\")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, FolderPath
| order by Timestamp desc

// ===== Q1b  Executables started from skills/plugins folders, plus published kit file names =====
// ATT&CK: T1574.002, T1036.005 (analyst mapping)
// Expected noise: legitimate skills that bundle helper binaries; review parent and signer.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where (FolderPath has_any (@"\.claude\skills", @"\.claude\plugins") and FileName endswith ".exe")
    or FileName in~ ("vibecodecalc.exe", "council-worker.exe", "RightForm.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

// ===== Q2  Hidden PowerShell adding Defender exclusions (loader behaviour) =====
// ATT&CK: T1059.001 PowerShell, T1562.001 Disable or Modify Tools (analyst mapping)
// Hypothesis: the loader runs powershell Add-MpPreference -ExclusionPath on %TEMP% and C:\ProgramData paths, then cmd /C gpupdate /force.
// Expected noise: admin scripts, Intune/GPO baselines, installers that add exclusions. Allow-list by parent, signer, account.
// Telemetry: Defender for Endpoint P2 (DeviceProcessEvents)
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_all ("Add-MpPreference", "ExclusionPath")
| where ProcessCommandLine has_any (@"ProgramData\Windows\Microsoft", @"ProgramData\Microsoft\Windows", "$env:TEMP")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName,
          InitiatingProcessFolderPath, InitiatingProcessSignerType
| order by Timestamp desc

// ===== Q3  Fake RuntimeBroker.exe outside System32 =====
// ATT&CK: T1036.005 Match Legitimate Name (analyst mapping)
// Hypothesis: the trojan installs as C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe; the legitimate binary lives in System32.
// Expected noise: low; verify any hit by path and signer.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName =~ "RuntimeBroker.exe"
| where FolderPath !startswith @"C:\Windows\System32"
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc

// ===== Q4  Persistence: published scheduled-task names in the task cache =====
// ATT&CK: T1053.005 Scheduled Task (analyst mapping)
// Hypothesis: four tasks under Microsoft\Windows\... and Microsoft\Location\... names launch the fake RuntimeBroker.
// Expected noise: low; names are campaign-specific. The TaskCache registry path is an analyst assumption.
DeviceRegistryEvents
| where Timestamp > ago(14d)
| where RegistryKey has "TaskCache"
| where RegistryKey has_any ("SvcRestartTaskWindowsLogins", "ProgramDataUpdate", "ScheduledDef", "MicrosoftUpdaterMachineCore")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, InitiatingProcessFileName
| order by Timestamp desc

// ===== Q5  C2 behaviour (TCP 406/408 to public IPs) + published IOC sweep =====
// ATT&CK: T1571 Non-Standard Port (analyst mapping), T1071 (IOC sweep)
// Hypothesis: the trojan talks WebSocket on TCP 406 and GET /task/<id> on TCP 408; published C2 hosts/IPs seen July-Nov 2026.
// Expected noise: TCP 406/408 is rare; some internal apps use them (excluded when private).
let ioc_hosts = dynamic(["mopsikimilie.cc", "mopsteam.cc", "moooooooooooops.cv", "promptreel.xo.je"]);
let ioc_ips = dynamic(["145.63.134.94", "192.162.199.167"]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where (RemotePort in (406, 408) and not(ipv4_is_private(RemoteIP)))
    or RemoteIP in (ioc_ips)
    or RemoteUrl has_any (ioc_hosts)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort, RemoteUrl
| order by Timestamp desc

// Proactive note (hunting, not detection): once tuned, Q2 (threshold: 1 event from a non-admin parent) and Q3 (1 event) are the best candidates for a Defender custom detection.
```

## CrowdStrike Falcon (CQL)

```
// HUNT DROP #23 | TrojanPony renamed signed updater / fake AI skills | builds on Intel Drop #56
// UNTESTED in a live tenant: test and tune before any production use.
// Time window: set the Falcon time picker to the last 14 days.
// Lines marked [UNVERIFIED] use syntax or fields not seen in the public pages opened in this run.

// ===== Q1  Executables run from agent skills/plugins folders or with published kit names =====
// ATT&CK: T1574.002, T1036.005 (analyst mapping)
// Hypothesis: a renamed signed Notepad++ updater runs from ~/.claude/skills or ~/.claude/plugins and side-loads libcurl.dll.
// Expected noise: legitimate skills that bundle helper binaries.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\\.claude\\(skills|plugins)\\.*\.exe$/i OR ImageFileName=/\\(vibecodecalc|council-worker|RightForm)\.exe$/i
| groupBy([aid, UserName, ImageFileName, ParentBaseFileName], function=[count(as=runs), collect(CommandLine)], limit=max)
| sort(runs, limit=1000)

// ===== Q2  Defender exclusions added from PowerShell =====
// ATT&CK: T1059.001, T1562.001 (analyst mapping)
// Hypothesis: loader runs powershell Add-MpPreference -ExclusionPath on %TEMP% and C:\ProgramData paths.
// Expected noise: admin/Intune baselines; allow-list by ParentBaseFileName and UserName.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(powershell|pwsh)\.exe$/i
| CommandLine=/Add-MpPreference.*ExclusionPath/i
| groupBy([aid, UserName, ParentBaseFileName], function=[count(as=runs), collect(CommandLine)], limit=max)
| sort(runs, limit=1000)

// ===== Q3  Fake RuntimeBroker.exe outside System32 =====
// ATT&CK: T1036.005 (analyst mapping)
// Hypothesis: trojan installs as C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe.
// Expected noise: low.
// [UNVERIFIED] negated regex filter ImageFileName!=/.../i (field!=/regex/ syntax not seen in pages opened)
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\RuntimeBroker\.exe$/i
| ImageFileName!=/\\System32\\/i
| table([aid, UserName, ImageFileName, ParentBaseFileName, CommandLine], limit=1000)

// ===== Q4  C2 behaviour: TCP 406/408 to public addresses =====
// ATT&CK: T1571 (analyst mapping)
// Hypothesis: trojan uses TCP 406 (WebSocket) and 408 (GET /task/<id>).
// Expected noise: low; rare ports.
#event_simpleName=NetworkConnectIP4 event_platform=Win
| in(RemotePort, values=[406, 408])
| !cidr(RemoteAddressIP4, subnet=["224.0.0.0/4", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/32"])
| groupBy([aid, RemoteAddressIP4, RemotePort], limit=max)
| sort(_count, limit=1000)

// ===== Q5a  IOC sweep: published C2 domains (DNS) =====
// ATT&CK: T1071 (analyst mapping). Hosts published July-Nov 2026; infrastructure rotates, so treat misses as non-conclusive.
#event_simpleName=DnsRequest event_platform=Win
| in(DomainName, values=["mopsikimilie.cc", "mopsteam.cc", "moooooooooooops.cv", "promptreel.xo.je"])
| groupBy([aid, DomainName], limit=max)

// ===== Q5b  IOC sweep: published C2 IPs =====
#event_simpleName=NetworkConnectIP4 event_platform=Win
| in(RemoteAddressIP4, values=["145.63.134.94", "192.162.199.167"])
| groupBy([aid, RemoteAddressIP4, RemotePort], limit=max)

// Proactive note (hunting, not detection): once tuned, Q2 and Q3 are candidates for a Falcon correlation rule / custom IOA (threshold: 1 event from a non-admin parent).
```

Queries are untested: tune before use.

## Sources

1. TrojanPony: A Live Skills Malware Campaign... <https://www.air.security/blog-posts/trojanpony>
2. TrojanPony Campaign Spreads MopsStealer... <https://hackread.com/trojanpony-mopsstealer-fake-ai-coding-skills-github/>
