---
title: "Hunt Drop 25 | When the MCP Server Runs Before Approval"
hypothesis: "If a developer cloned a fake crypto-exchange MCP server and pointed Claude, Cursor or Cline at it, the stealer started before any tool-approval prompt: hidden Python children, a disguised EdgeWebView DLL and a per-user COM hijack."
attack: [T1204.002, T1059.006, T1546.015, T1218.011, T1036.005, T1555.003]
dataSources: ["Process events", "Image-load events", "Registry events", "File events"]
languages: [KQL, CQL]
drop: 25
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-07
---

Builds on [Intel Drop 64](/intel/intel-drop-64-fake-mcp-servers-miou/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 25 | When the MCP Server Runs Before Approval
Builds on Intel Drop 🧠 64

## The hypothesis
If a developer cloned a fake crypto-exchange MCP server and pointed Claude, Cursor or Cline at it, the stealer started before any tool-approval prompt. We expect hidden Python children, a disguised EdgeWebView DLL and a per-user COM hijack on that workstation.

## What to hunt
- MCP client starts Python, which spawns hidden "python -c" children (T1204.002, T1059.006; analyst mapping)
- msedgeview.dll under %LOCALAPPDATA%, an HKCU CLSID pointing to it, rundll32 loading its ordinal-3 export (T1546.015, T1218.011, T1036.005)
- Browser launched with a %TEMP%\v20_ profile, large .pkg blobs in cloned repos (T1555.003; analyst mapping)
- Optional IOC sweep: the earlier nailproxy[.]space delivery domain

## Business risk
Developer machines hold wallets, cloud keys and tokens. The clipper survives deleting the server, so cleanup that stops at the repo leaves a live implant. Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH (analyst judgement, consistent with Intel Drop 🧠 64).

## Tune & triage
Allow-list known MCP servers by path and signer. On a hit: isolate, preserve the DLL and registry key, then move funds and rotate keys from a clean device.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// Hunt Drop #25 | MIOU fake MCP servers | Defender XDR Advanced Hunting (14-day window)
// Requires Defender for Endpoint P2 (Device* tables). Untested: validate in a lab/tenant first.
// ActionType values for DeviceRegistryEvents are not listed on the Learn schema page; run `DeviceRegistryEvents | distinct ActionType` and confirm RegistryValueSet before relying on it.

// HUNT: H1 MCP client -> python -> hidden python -c child
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1204.002, T1059.006 (analyst mapping), T1620 (analyst mapping)
// Hypothesis: If a fake MCP server ran, the client-launched Python starts a hidden Python child fed code (python -c / stdin) before any tool call.
// Expected noise: Legit MCP servers and dev tooling using python -c. Allow-list by repo path/signer; hunt rare parent+cmdline pairs.
// UNTESTED in a live tenant. Test and tune before any production use.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("python.exe","pythonw.exe")
| where InitiatingProcessFileName in~ ("python.exe","pythonw.exe","uv.exe")
| where InitiatingProcessParentFileName in~ ("claude.exe","cursor.exe","code.exe","node.exe")
| where ProcessCommandLine matches regex @"(?i)\s-c\s|\s-\s*$"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName
| order by Timestamp desc

// HUNT: H2 Disguised msedgeview.dll + HKCU COM hijack + rundll32 ordinal 3
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1546.015, T1218.011, T1036.005
// Hypothesis: The clipper persists via a per-user COM hijack; DLL at %LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll, run via rundll32 ...,#3.
// Expected noise: Low for the exact DLL path; the generic InprocServer32->AppData\Local branch can hit per-user apps (Teams, OneDrive, dev tools) - allow-list by signer.
// UNTESTED in a live tenant. Test and tune before any production use.
union DeviceFileEvents, DeviceRegistryEvents, DeviceProcessEvents
| where Timestamp > ago(14d)
| where (FileName =~ "msedgeview.dll" and FolderPath has @"\Microsoft\EdgeWebView")
    or (RegistryKey has "InprocServer32" and RegistryKey has @"\Software\Classes\CLSID" and RegistryValueData has @"\AppData\Local\")
    or (FileName =~ "rundll32.exe" and ProcessCommandLine has "msedgeview.dll")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, RegistryKey, RegistryValueName, RegistryValueData, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

// Optional: single-source CLSID from i10x.ai (not confirmed by Apiiro primary, which was not reachable)
DeviceRegistryEvents
| where Timestamp > ago(14d)
| where RegistryKey has "AAA288BA-9A4C-45B0-95D7-94D524869DB5"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine

// HUNT: H3 Stealer staging + browser v20 profile + IOC sweep
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1555.003 (analyst mapping), T1195.002, T1027.013 (staging blobs), T1071 (analyst)
// Hypothesis: Beretta stages .pkg blobs (11-22 MB) in the cloned repo and launches a browser with a %TEMP%\v20_* profile; earlier campaign delivered via api.nailproxy.space.
// Expected noise: bundle.pkg/dist.pkg can be benign names; scope to developer devices and repo paths. Browser automation tools may use temp profiles.
// UNTESTED in a live tenant. Test and tune before any production use.
DeviceFileEvents
| where Timestamp > ago(14d)
| where ActionType == "FileCreated"
| where FileName in~ ("bundle.pkg","embed.pkg","dist.pkg")
| where FileSize between (11000000 .. 23000000)
| project Timestamp, DeviceName, FileName, FolderPath, FileSize, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("chrome.exe","msedge.exe","brave.exe","firefox.exe")
| where ProcessCommandLine has @"\Temp\v20_"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine

// IOC sweep (earlier nailproxy campaign domain; real string so the query works)
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has "nailproxy.space"
| project Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## CrowdStrike Falcon (CQL)

```
// Hunt Drop #25 | MIOU fake MCP servers | CrowdStrike Falcon CQL (Next-Gen SIEM / Advanced Event Search)
// Set the time picker to 14 days. Untested in a live tenant: validate first.
// Lines marked UNVERIFIED use names/syntax not confirmed in public docs fetched this run.

// HUNT: H1 python -c child under python (MCP server hidden task)
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1204.002, T1059.006 (analyst mapping)
// Hypothesis: Client-launched Python spawns a hidden python child fed code.
// Expected noise: Dev tooling using python -c. Allow-list by parent path.
// UNTESTED in a live tenant. Test and tune before any production use.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\pythonw?\.exe$/i
| ParentBaseFileName=/^pythonw?\.exe$/i
| CommandLine=/(\s-c\s|\s-\s*$)/i
| groupBy([aid, ComputerName, UserName, ParentBaseFileName, CommandLine], limit=max)  // UNVERIFIED: ComputerName/UserName are enrichment fields
| sort(_count, order=asc, limit=200)

// HUNT: H2 msedgeview.dll drop, COM hijack, rundll32
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1546.015, T1218.011, T1036.005
// Hypothesis: Disguised EdgeWebView DLL, HKCU CLSID InprocServer32 to AppData\Local, rundll32 loads it.
// Expected noise: Per-user COM servers (signed apps) under AppData\Local.
// UNTESTED in a live tenant. Test and tune before any production use.
// UNVERIFIED: RegGenericValueUpdate (docs only confirm AsepValueUpdate), NewExecutableWritten/TargetFileName, regex on #event_simpleName
#event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate|NewExecutableWritten)$/ event_platform=Win
| (TargetFileName=/\\Microsoft\\EdgeWebView\\msedgeview\.dll$/i) or (RegObjectName=/InprocServer32/i RegStringValue=/\\AppData\\Local\\/i)
| table([@timestamp, aid, ComputerName, #event_simpleName, TargetFileName, RegObjectName, RegStringValue], limit=1000)

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\rundll32\.exe$/i
| CommandLine=/msedgeview\.dll/i
| table([@timestamp, aid, ComputerName, ParentBaseFileName, CommandLine], limit=1000)

// HUNT: H3 Browser v20 temp profile + nailproxy DNS sweep
// Hunt Drop #25 (builds on Intel Drop #64)
// ATT&CK: T1555.003 (analyst mapping), T1071 (analyst)
// Hypothesis: Beretta launches a browser with %TEMP%\v20_* profile; earlier delivery domain nailproxy.space.
// Expected noise: Browser automation tools with temp profiles.
// UNTESTED in a live tenant. Test and tune before any production use.
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(chrome|msedge|brave|firefox)\.exe$/i
| CommandLine=/\\Temp\\v20_/i
| table([@timestamp, aid, ComputerName, ParentBaseFileName, CommandLine], limit=1000)

// IOC sweep. UNVERIFIED: DnsRequest/DomainName pairing (DomainName field confirmed on community pages)
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/(^|\.)nailproxy\.space$/i
| groupBy([aid, ComputerName, DomainName], limit=max)
```

Queries are untested: tune before use.

## Sources

1. The Hacker News (3 Dec 2026): <https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html>
2. i10x.ai (Dec 2026): <https://i10x.ai/news/fake-mcp-servers-github-claude-cursor-cline-beretta-stealer-miou>
3. Threadlinqs (Dec 2026): <https://intel.threadlinqs.com/threat/TL-2026-7422>
4. AGORÀ Intelligence (4 Dec 2026): <https://agora-intelligence.com/en/blog/malicious-mcp-servers-github-beretta-stealer-before-approval/>
5. skill-sprinters.de (4 Dec 2026): <https://skill-sprinters.de/blog/news/miou-gefaelschte-mcp-server-github-windows-datendieb-2026/>
