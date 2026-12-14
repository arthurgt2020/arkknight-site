---
title: "Hunt Drop 28 | Hunting the Vite Dev-Server Takeover"
hypothesis: "If a Vite dev server exposed with --host (CVE-2026-140097) was hit, a Node process will spawn recon and download tools, then a loader and Havoc implant will call out over port 443."
attack: [T1190, T1059, T1105, T1055.012, T1071.001, T1098.004]
dataSources: ["Process events", "Network events", "File events"]
languages: [KQL, CQL]
drop: 28
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-14
---

Builds on [Intel Drop 76](/intel/intel-drop-76-vite-dev-server-havoc-backdoor/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 28 | Hunting the Vite Dev-Server Takeover
Builds on Intel Drop 🧠 76

## The hypothesis
If a Vite dev server exposed with --host (CVE-2026-140097) was hit, a Node process will spawn recon and download tools, then a loader and Havoc implant will call out over port 443.

## What to hunt
- node spawning cmd, PowerShell, curl or certutil (T1190, T1059, T1105)
- cellbudget.exe loader and dllhost.exe making web connections (T1055.012, analyst mapping)
- Beacons to a Kubernetes-style /api/v1/pods path (T1071.001)
- New SSH keys and hidden temp files from Node on Linux hosts (T1098.004, analyst mapping)

## Business risk
Developer and build hosts hold cloud, AI-service and source-control tokens, so a foothold can reach production environments through the pipeline. Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH (analyst judgement; below Intel Drop 🧠 76 because exposure depends on --host use).

## Tune & triage
Allow-list known npm and build scripts by parent command line. On a hit: isolate the host, review dev-server access logs, rotate tokens in that user's environment, check SSH keys.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// HUNT DROP #28 - Defender XDR Advanced Hunting (KQL) - builds on Intel Drop #76
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.

// ---------- H1: Node/Vite process spawning recon and download tools ----------
// Hunt: vite-devserver-child-process | ATT&CK: T1190, T1059.003, T1059.001, T1105 (analyst mapping; source names curl/PowerShell/certutil, whoami, hostname)
// Hypothesis: an exposed Vite dev server (CVE-2026-140097) runs attacker code, so node spawns shells or download tools.
// Expected noise: developers' npm scripts legitimately spawn cmd/powershell/curl. Tune by InitiatingProcessCommandLine and user group.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("node.exe", "node")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "curl.exe", "certutil.exe", "whoami.exe", "hostname.exe", "sh", "bash", "curl", "wget")
| where not(InitiatingProcessCommandLine has "esbuild")
| project Timestamp, DeviceName, AccountName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp desc

// ---------- H2: dllhost.exe / unsigned loader making direct web connections ----------
// Hunt: dllhost-web-egress | ATT&CK: T1055.012 (analyst mapping; THN cites retired T1093), T1071.001
// Hypothesis: Havoc stage 2 beacons over 443; stage 3 is hollowed into dllhost.exe, which rarely talks to the internet.
// Expected noise: low; some legitimate COM surrogate traffic. Review RemoteUrl and rarity across the estate.
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName =~ "dllhost.exe"
| where RemotePort in (80, 443)
| where not(ipv4_is_private(RemoteIP))
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by DeviceName, RemoteIP, RemoteUrl
| order by Connections desc

// ---------- H2b: Kubernetes-style C2 path from a non-cloud-tool process ----------
// ATT&CK: T1071.001 | Expected noise: legitimate kubectl/agents; exclude known cluster tooling.
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has "/api/v1/pods"
| where InitiatingProcessFileName !in~ ("kubectl.exe", "kubelet.exe", "chrome.exe", "msedge.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP

// ---------- H3 (Linux dev hosts): Node-initiated key and temp-file drops ----------
// Hunt: node-ssh-key-drop | ATT&CK: T1098.004 (analyst mapping), T1552.001 (analyst mapping)
// Hypothesis: post-exploitation backdoor drops an SSH key and hidden temp files (/tmp/.ls1a reported for older implants).
// Expected noise: developer tooling editing ~/.ssh. Requires Defender for Endpoint on Linux.
DeviceFileEvents
| where Timestamp > ago(14d)
| where (FolderPath startswith "/tmp/.ls1a") or (FileName == "authorized_keys" and InitiatingProcessFileName in~ ("node", "sh", "bash"))
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine

// ---------- IOC sweep (optional; infrastructure rotates) ----------
// IOCs from THN / SecNews / SecurityOnline reports of Unit 42 research. Real strings below so the query works.
let iocIps = dynamic(["167.254.242.39", "185.189.160.75"]);
union
( DeviceNetworkEvents | where Timestamp > ago(14d)
  | where RemoteIP in (iocIps) or RemoteUrl has "windows-upgrade.app"
  | project Timestamp, DeviceName, Source = "net", Detail = strcat(RemoteIP, " ", RemoteUrl), InitiatingProcessFileName ),
( DeviceProcessEvents | where Timestamp > ago(14d)
  | where FileName in~ ("cellbudget.exe") or ProcessCommandLine has_any ("167.254.242.39", "windows-upgrade.app") or SHA256 == "ed8381e7d14b8df61dc73133c030d1cce3e51c867853f192792cf5f1518516f0"
  | project Timestamp, DeviceName, Source = "proc", Detail = ProcessCommandLine, InitiatingProcessFileName ),
( DeviceFileEvents | where Timestamp > ago(14d)
  | where FileName in~ ("cellbudget.exe") or SHA256 == "ed8381e7d14b8df61dc73133c030d1cce3e51c867853f192792cf5f1518516f0"
  | project Timestamp, DeviceName, Source = "file", Detail = strcat(FolderPath, "\\", FileName), InitiatingProcessFileName )
| order by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
// HUNT DROP #28 - CrowdStrike Falcon CQL (Next-Gen SIEM / Advanced Event Search) - builds on Intel Drop #76
// UNTESTED in a live tenant: test and tune before use. Set the time picker to 14 days (CQL has no ago()).
// Lines marked [UNVERIFIED] use a field or form not confirmed in this run (see CQL double-check table in the markdown).

// ---------- H1: node spawning shells / download tools (Windows + Linux) ----------
// Hunt: vite-devserver-child-process | ATT&CK: T1190, T1059, T1105 (analyst mapping)
// Hypothesis: exposed Vite dev server runs attacker code, so node spawns recon and download tools.
// Expected noise: developer npm scripts. Tune by CommandLine and UserName.
#event_simpleName=ProcessRollup2 ParentBaseFileName=/^node(\.exe)?$/i
| ImageFileName=/(\\|\/)(cmd|powershell|pwsh|curl|certutil|whoami|hostname|sh|bash|wget)(\.exe)?$/i
| table([aid, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// ---------- H2: dllhost.exe with outbound web connections ----------
// Hunt: dllhost-web-egress | ATT&CK: T1055.012 (analyst mapping), T1071.001
// Expected noise: low. ContextBaseFileName on NetworkConnectIP4 and the cidr() form are [UNVERIFIED].
#event_simpleName=NetworkConnectIP4 ContextBaseFileName=dllhost.exe RemotePort=/^(80|443)$/
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
| groupBy([aid, RemoteAddressIP4, RemotePort], limit=max)

// ---------- IOC sweep (optional; infrastructure rotates) ----------
// Real strings so the query works. Network + DNS:
(#event_simpleName=DnsRequest DomainName=/(^|\.)windows-upgrade\.app$/i) or (#event_simpleName=NetworkConnectIP4 RemoteAddressIP4=/^(167\.254\.242\.39|185\.189\.160\.75)$/)
| groupBy([aid, #event_simpleName, DomainName, RemoteAddressIP4], limit=max)

// Loader on disk / executed:
#event_simpleName=ProcessRollup2 (ImageFileName=/\\cellbudget\.exe$/i or SHA256HashData="ed8381e7d14b8df61dc73133c030d1cce3e51c867853f192792cf5f1518516f0")
| table([aid, UserName, ImageFileName, CommandLine, ParentBaseFileName], limit=1000)
```

Queries are untested: tune before use.

## Sources

1. Hackers exploit critical Vite flaw <https://thehackernews.com/2026/12/hackers-exploit-critical-vite-flaw-to.html>
2. Vite CVE-2026-140097 Havoc <https://www.secnews.gr/en/758332/vite-cve-2026-140097-havoc/>
3. CVE-2026-140097 Vite dev server RCE exploited <https://securityonline.info/cve-2026-140097-vite-dev-server-rce-exploited/>
