---
title: "Hunt Drop 31 | Hunting SUOMIRAT: ClickFix to Rust Backdoor"
hypothesis: "If a user pasted a KongTuke ClickFix command, we expect cmd.exe to pull a bootstrap with curl or bitsadmin, then a renamed signed vclreg.exe to load a vclx370 DLL from a user Themes folder and beacon out over HTTPS."
attack: [T1204.004, T1197, T1105, T1553.005, T1059, T1568.002, T1071.001, T1021.002, T1570]
dataSources: ["Process events", "File events", "Registry events", "Network events", "DNS events"]
languages: [KQL, CQL]
drop: 31
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-21
---

Builds on [Intel Drop 88](/intel/intel-drop-88-suomirat-clickfix-worming-rust-backdoor/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 31 | Hunting SUOMIRAT: ClickFix to Rust Backdoor
Builds on Intel Drop 🧠 88

## The hypothesis
If a user pasted a KongTuke ClickFix command, we expect cmd.exe to pull a bootstrap with curl or bitsadmin, then a renamed signed vclreg.exe to load a vclx370 DLL from a user Themes folder and beacon out over HTTPS.

## What to hunt
- Paste-and-run cmd /c start /min with curl or bitsadmin fetching /ue/ paths (T1204.004, T1197, T1105)
- vclreg.exe -q vclx370.bpl running from AppData\Microsoft\Windows\Themes (T1553.005, T1059)
- Rare HTTPS beacons to name-plus-four-digit .com/.net domains (T1568.002, T1071.001)
- SMB sweeps on port 445 from user-writable paths, as the worm module is operator-triggered (T1021.002, T1570)

## Business risk
A foothold that can run operator tasks and spread over SMB turns one pasted command into a domain-wide incident, and shared admin shares across GCC estates widen the blast radius. Elastic saw no worm activity in its telemetry. Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH (analyst judgement, consistent with Intel Drop 🧠 88).

## Tune & triage
Allow-list installers that legitimately use bitsadmin. On a hit: isolate, preserve the Themes folder, review proxy logs, hunt the same artefacts fleet-wide, reset credentials used on the host. Escalate to IR if SMB staging or new persistence appears.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// ===== Hunt Drop #31 | SUOMIRAT (Intel Drop #88) | Microsoft Defender XDR Advanced Hunting =====
// Source: Elastic Security Labs 18 Dec 2026 (primary). ALL QUERIES UNTESTED in a live tenant: test and tune before use.
// Licensing: Defender for Endpoint P2 (device tables). ActionType values are not listed on the Learn column pages; confirm in the portal schema reference.

// ---------- H1: ClickFix paste-and-run bootstrap ----------
// Hunt Drop #31 H1 | ClickFix bootstrap fetch
// ATT&CK: T1204.004, T1197, T1105 (source-listed)
// Hypothesis: a pasted command runs cmd /c start /min with curl.exe or bitsadmin /transfer pulling /ue/c|x|b/<id> into AppData\Microsoft\Windows\Themes.
// Expected noise: legitimate installers using bitsadmin/curl; allow-list by signer/parent.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("cmd.exe", "curl.exe", "bitsadmin.exe", "powershell.exe")
| where ProcessCommandLine matches regex @"/ue/[cxb]/"
    or (ProcessCommandLine has_any ("curl", "bitsadmin") and ProcessCommandLine contains @"Windows\Themes")
    or (InitiatingProcessFileName =~ "explorer.exe" and FileName =~ "cmd.exe"
        and ProcessCommandLine has_all ("start", "/min") and ProcessCommandLine has_any ("curl", "bitsadmin"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

// ---------- H2: renamed signed loader, side-loaded DLL, persistence ----------
// Hunt Drop #31 H2 | vclreg.exe / vclx370 loader artefacts
// ATT&CK: T1553.005, T1059 (source-listed); Run key / Startup persistence = analyst mapping T1547.001
// Hypothesis: vclreg.exe -q vclx370.bpl runs from the user Themes folder; ThemeCache Run value or ThemeCache.cmd appears for fallback persistence.
// Expected noise: low for these names; vclreg.exe is also a legitimate Embarcadero runtime tool name on developer hosts.
union
(DeviceProcessEvents
 | where Timestamp > ago(14d)
 | where FileName =~ "vclreg.exe" or ProcessCommandLine has_any ("vclx370", "vclimg370")
 | project Timestamp, DeviceName, Source="process", Evidence=ProcessCommandLine, Detail=FolderPath, Actor=InitiatingProcessFileName),
(DeviceFileEvents
 | where Timestamp > ago(14d)
 | where ActionType in ("FileCreated", "FileRenamed")
 | where FileName in~ ("vclx370.bpl", "vclx370.dat", "vclimg370.bpl", "vclimg370-host.exe", "ThemeCache.cmd", ".vclimg370.tmp")
     or (FileName =~ "vclreg.exe" and FolderPath contains @"Windows\Themes")
 | project Timestamp, DeviceName, Source="file", Evidence=FileName, Detail=FolderPath, Actor=InitiatingProcessFileName),
(DeviceRegistryEvents
 | where Timestamp > ago(14d)
 | where ActionType == "RegistryValueSet"
 | where RegistryKey endswith @"\CurrentVersion\Run" and RegistryValueName =~ "ThemeCache"
 | project Timestamp, DeviceName, Source="registry", Evidence=RegistryValueName, Detail=RegistryValueData, Actor=InitiatingProcessFileName)
| order by Timestamp desc

// ---------- H3: C2 IOC sweep, DGA-shaped lookups, SMB sweep ----------
// Hunt Drop #31 H3 | SUOMIRAT egress and SMB spread
// ATT&CK: T1071.001, T1568.002, T1021.002, T1570 (source-listed)
// Hypothesis: loader egress over HTTPS to published C2 domains or to word+4-digit .com/.net DGA names; worm module probes TCP 445 on many hosts.
// Expected noise: DGA-shape regex is broad (CDN-style names); the 445 fan-out threshold (10) is an analyst value, tune to your estate.
let ioc = dynamic(["cdnbox7258.com","syncjob4080.com","webupdate6281.net","authmail8781.net","syncservice9638.com","linktrust1611.com","glegchner.com"]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has_any (ioc)
    or InitiatingProcessFileName =~ "vclreg.exe"
    or (RemoteUrl matches regex @"(?i)^[a-z]{3,14}\d{4}\.(com|net)$" and InitiatingProcessFolderPath contains @"\AppData\")
| project Timestamp, DeviceName, InitiatingProcessAccountName, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Timestamp desc

// SMB fan-out from user-writable paths (hourly)
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemotePort == 445 and ActionType == "ConnectionSuccess"
| where InitiatingProcessFolderPath contains @"\AppData\"
| summarize Targets = dcount(RemoteIP) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, bin(Timestamp, 1h)
| where Targets >= 10
```

## CrowdStrike Falcon (CQL)

```
// ===== Hunt Drop #31 | SUOMIRAT (Intel Drop #88) | CrowdStrike Falcon NG-SIEM / Advanced Event Search (CQL) =====
// Source: Elastic Security Labs 18 Dec 2026 (primary). ALL QUERIES UNTESTED in a live tenant: test and tune before use.
// Time window: set the time picker to 14 days. Fields marked [UNVERIFIED] could not be confirmed in public docs in this run.
// cqlsearch.com was not reachable (URL not on this sandbox's allowlist); fallback: library.humio.com + CrowdStrike logscale-community-content.

// ---------- H1: ClickFix bootstrap fetch ----------
// Hunt Drop #31 H1 | ATT&CK T1204.004, T1197, T1105 | Hypothesis: cmd/curl/bitsadmin fetch /ue/c|x|b/<id> or write into Windows\Themes
// Expected noise: installers using bitsadmin/curl; allow-list by parent and signer.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(cmd|curl|bitsadmin|powershell)\.exe$/i
| CommandLine=/(\/ue\/[cxb]\/|(curl|bitsadmin).*Windows\\Themes)/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// ---------- H2: renamed loader and side-loaded DLL ----------
// Hunt Drop #31 H2 | ATT&CK T1553.005, T1059; persistence analyst mapping T1547.001 | Hypothesis: vclreg.exe -q vclx370.bpl from the Themes folder
// Expected noise: low; vclreg.exe is also a legitimate Embarcadero runtime tool name on developer hosts.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\vclreg\.exe$/i OR CommandLine=/(vclx370|vclimg370)/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// H2b: file writes and Run key [UNVERIFIED: TargetFileName on NewExecutableWritten, RegObjectName/RegValueName on AsepValueUpdate]
(#event_simpleName=NewExecutableWritten TargetFileName=/(vclx370|vclimg370)|\\vclreg\.exe$/i)
OR (#event_simpleName=AsepValueUpdate RegValueName=/ThemeCache/i)
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, RegObjectName, RegValueName], limit=1000)

// ---------- H3: C2 IOC sweep, DGA-shaped DNS, SMB fan-out ----------
// Hunt Drop #31 H3 | ATT&CK T1071.001, T1568.002, T1021.002, T1570 | Hypothesis: published C2 domains; word+4-digit .com/.net lookups; many 445 targets
// Expected noise: DGA-shape regex is broad; the 445 threshold (10) is an analyst value.
#event_simpleName=DnsRequest
| DomainName=/(^|\.)(cdnbox7258|syncjob4080|webupdate6281|authmail8781|syncservice9638|linktrust1611|glegchner)\.(com|net)$/i
| groupBy([aid, DomainName], function=count())

// DGA-shaped names seen on few hosts
#event_simpleName=DnsRequest
| DomainName=/^[a-z]{3,14}\d{4}\.(com|net)$/i
| groupBy([DomainName], function=[count(aid, distinct=true, as=hosts), count(as=lookups)])
| hosts <= 3
| sort(lookups, order=desc, limit=200)

// SMB fan-out per process [UNVERIFIED: ContextProcessId on NetworkConnectIP4]; pivot on ContextProcessId to the ProcessRollup2 TargetProcessId
#event_simpleName=NetworkConnectIP4 event_platform=Win RemotePort=445
| groupBy([aid, ContextProcessId], function=count(RemoteAddressIP4, distinct=true, as=targets))
| targets >= 10
```

Queries are untested: tune before use.

## Sources

1. SUOMIRAT: Meet the Rust backdoor distributed via KongTuke with worm capabilities <https://elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke>
2. New Rust-based SUOMIRAT backdoor with worm capabilities <https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html>
