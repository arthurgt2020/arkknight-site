---
title: "Hunt Drop 36 | PaperCut Under Attack: Hunt the Print Server"
hypothesis: "If an internet-facing PaperCut NG/MF server was exploited, we'd expect its own service (pc-app) to start shells, gain a plugin nobody installed, or call an address it's never used."
attack: [T1190, T1059, T1505, T1070.004, T1071.001]
dataSources: ["Process events", "File events", "Network events"]
languages: [KQL, CQL]
drop: 36
risk: { likelihood: 4, impact: 4 }
status: published
date: 2026-12-28
---

Builds on [Intel Drop 97](/intel/intel-drop-97-papercut-servers-attacked-before-the-fix/).

## The hypothesis
If an internet-facing PaperCut NG/MF server was exploited, we'd expect its own service (pc-app) to start shells, gain a plugin nobody installed, or call an address it's never used.

## What to hunt
- pc-app launching cmd, PowerShell, curl or discovery tools (T1190, T1059)
- New files in server/lib-ext, or a missing server.log (T1505, T1070.004)
- pc-app connecting to new public IPs (T1071.001)

## Business risk
PaperCut confirms targeted attacks but hasn't published CVE IDs yet. Fixed builds 26.0.8 and 25.0.15 are due 28 Dec, 23:00 UTC. In a separate August intrusion, eSentire saw attackers move from a PaperCut server to a domain controller. Risk score: Likelihood 4 × Impact 4 = 16/25, CRITICAL

## Tune & triage
Allow-list upgrades and approved plugins. If you see a shell under pc-app, preserve server.log and isolate the server.

**Risk: 16/25 CRITICAL** (likelihood 4 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// =====================================================================
// HUNT DROP #36 | PaperCut NG/MF under zero-day attack | Microsoft Defender XDR
// Builds on Intel Drop #97. Run date 28 Dec 2026.
// UNTESTED IN A LIVE TENANT: test and tune before use. Run each query separately.
// =====================================================================

// ---------------------------------------------------------------------
// QUERY 1 (H1) | PaperCut application server starts a shell or admin tool
// Hunt Drop #36 | ATT&CK: T1190, T1059.001, T1059.003, T1059.004
// Hypothesis: if an exposed PaperCut server was exploited, pc-app becomes the
//   parent of a shell, script host, download tool or discovery command.
// Expected noise: upgrades, support tooling, admin scripts run by PaperCut.
// ---------------------------------------------------------------------
let Tools = dynamic(["cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe","certutil.exe","bitsadmin.exe","curl.exe","msiexec.exe","whoami.exe","net.exe","net1.exe","nltest.exe","nslookup.exe","dsquery.exe","tasklist.exe","systeminfo.exe","ipconfig.exe","sh","bash","dash","curl","wget","python3","perl","whoami","id"]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("pc-app.exe", "pc-app")
| where FileName in~ (Tools)
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, FolderPath, ProcessCommandLine, SHA256
| sort by Timestamp desc

// ---------------------------------------------------------------------
// QUERY 2 (H1, wider net) | Child process of pc-app not seen in the prior 3 weeks
// Hunt Drop #36 | ATT&CK: T1190, T1105 (analyst mapping)
// Hypothesis: a dropped payload started by pc-app has a name we have not seen before
//   (the Aug 2026 PaperCut intrusion launched a fake Copilot binary this way).
// Expected noise: first run after a PaperCut upgrade. Uses 30 days of data.
// ---------------------------------------------------------------------
let Known = DeviceProcessEvents
| where Timestamp between (ago(30d) .. ago(7d))
| where InitiatingProcessFileName in~ ("pc-app.exe", "pc-app")
| distinct DeviceId, FileName;
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("pc-app.exe", "pc-app")
| join kind=leftanti Known on DeviceId, FileName
| summarize Runs = count(), FirstSeen = min(Timestamp), Commands = make_set(ProcessCommandLine, 10) by DeviceName, FileName, FolderPath, SHA256
| sort by FirstSeen desc

// ---------------------------------------------------------------------
// QUERY 3 (H2) | New plugin files in lib-ext, or server.log deleted / renamed
// Hunt Drop #36 | ATT&CK: T1505, T1070.004 (T1070.004 is analyst mapping)
// Hypothesis: the attacker leaves a plugin in server/lib-ext or removes server.log.
// Expected noise: upgrades, approved plugins, normal log rotation by pc-app.
// Gap: lines removed from server.log from inside pc-app will NOT show here, and
//   file-delete events can be incomplete. Check the log itself.
// ActionType values: confirm in the in-portal schema reference.
// ---------------------------------------------------------------------
DeviceFileEvents
| where Timestamp > ago(14d)
| extend Finding = case(
    FolderPath matches regex @"(?i)[\\/]server[\\/]lib-ext([\\/]|$)", "File change in lib-ext",
    FileName =~ "server.log" and FolderPath contains "papercut" and ActionType in ("FileDeleted", "FileRenamed"), "server.log deleted or renamed",
    "")
| where Finding != ""
| project Timestamp, DeviceName, Finding, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| sort by Timestamp desc

// ---------------------------------------------------------------------
// QUERY 4 (H3) | pc-app connects to a public IP it has not used before
// Hunt Drop #36 | ATT&CK: T1071.001, T1105 (T1105 is analyst mapping)
// Hypothesis: a compromised application server calls out to an unfamiliar address.
// Expected noise: update checks, payment gateways, cloud print and mail services.
// Uses 30 days of data to build the baseline.
// ---------------------------------------------------------------------
let KnownDest = DeviceNetworkEvents
| where Timestamp between (ago(30d) .. ago(7d))
| where InitiatingProcessFileName in~ ("pc-app.exe", "pc-app") and RemoteIPType == "Public"
| distinct DeviceId, RemoteIP;
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("pc-app.exe", "pc-app")
| where ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
| join kind=leftanti KnownDest on DeviceId, RemoteIP
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Urls = make_set(RemoteUrl, 10), Ports = make_set(RemotePort, 10) by DeviceName, RemoteIP
| sort by FirstSeen desc

// ---------------------------------------------------------------------
// QUERY 5 (background IOC sweep) | AUGUST 2026 PaperCut intrusion, NOT the December wave
// Hunt Drop #36 | ATT&CK: T1071.001, T1105
// Source: eSentire, 28 Sep 2026. No IOCs are published for the December attacks.
// Hypothesis: a server missed in the August wave may still be compromised.
// Expected noise: low. The storage hosts are attacker buckets, not all of aliyuncs.com.
// ---------------------------------------------------------------------
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteIP in ("47.79.64.225", "156.227.0.13")
    or RemoteUrl has_any ("taibeianmo.oss-cn-hongkong.aliyuncs.com", "uneedcargo.oss-accelerate.aliyuncs.com")
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
// =====================================================================
// HUNT DROP #36 | PaperCut NG/MF under zero-day attack | CrowdStrike Falcon (CQL)
// Builds on Intel Drop #97. Run date 28 Dec 2026.
// UNTESTED IN A LIVE TENANT: test and tune before use. Run each query separately.
// TIME WINDOW: set the time picker to 14 days unless a query says otherwise.
// =====================================================================

// ---------------------------------------------------------------------
// QUERY 1 (H1) | PaperCut application server starts a shell or admin tool
// Hunt Drop #36 | ATT&CK: T1190, T1059.001, T1059.003, T1059.004
// Hypothesis: if an exposed PaperCut server was exploited, pc-app becomes the
//   parent of a shell, script host, download tool or discovery command.
// Expected noise: upgrades, support tooling, admin scripts run by PaperCut.
// Note: remove the FileName filter to review every child process of pc-app.
// UNVERIFIED: UserName may be empty on Linux hosts; the UID field is the alternative.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| in(field=ParentBaseFileName, values=["pc-app.exe", "pc-app"], ignoreCase=true)
| in(field=FileName, values=["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "msiexec.exe", "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "nslookup.exe", "dsquery.exe", "tasklist.exe", "systeminfo.exe", "ipconfig.exe", "sh", "bash", "dash", "curl", "wget", "python3", "perl", "whoami", "id"], ignoreCase=true)
| table([@timestamp, event_platform, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine, SHA256HashData])

// ---------------------------------------------------------------------
// QUERY 2 (H2) | New JAR or executable written into lib-ext
// Hunt Drop #36 | ATT&CK: T1505
// Hypothesis: the attacker leaves a plugin in server/lib-ext.
// Expected noise: upgrades and approved plugins.
// Gap: no documented Falcon event was confirmed for changes to server.log.
//   Review that file on the server, or forward it to NG-SIEM.
// ---------------------------------------------------------------------
#event_simpleName=/^(JarFileWritten|PeFileWritten|NewExecutableWritten)$/
| TargetFileName=/[\\\/]lib-ext[\\\/]/i
| table([@timestamp, ComputerName, #event_simpleName, TargetFileName, SHA256HashData, ContextBaseFileName])

// ---------------------------------------------------------------------
// QUERY 3 (H3) | Rare public destinations contacted by pc-app
// Hunt Drop #36 | ATT&CK: T1071.001
// Hypothesis: a compromised application server calls out to an unfamiliar address.
// Expected noise: update checks, payment gateways, cloud print and mail services.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4
| in(field=ContextBaseFileName, values=["pc-app.exe", "pc-app"], ignoreCase=true)
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/32"])
| groupBy([ComputerName, RemoteAddressIP4, RemotePort], function=count(as=Hits))
| sort(Hits, order=asc)

// ---------------------------------------------------------------------
// QUERY 4 (background IOC sweep) | AUGUST 2026 PaperCut intrusion, NOT the December wave
// Hunt Drop #36 | ATT&CK: T1071.001, T1105
// Source: eSentire, 28 Sep 2026. No IOCs are published for the December attacks.
// Hypothesis: a server missed in the August wave may still be compromised.
// Expected noise: low.
// ---------------------------------------------------------------------
#event_simpleName=/^(NetworkConnectIP4|DnsRequest)$/
| case {
    in(field=RemoteAddressIP4, values=["47.79.64.225", "156.227.0.13"]) | Finding := "August IP";
    in(field=DomainName, values=["taibeianmo.oss-cn-hongkong.aliyuncs.com", "uneedcargo.oss-accelerate.aliyuncs.com"], ignoreCase=true) | Finding := "August host";
  }
| table([@timestamp, ComputerName, Finding, ContextBaseFileName, RemoteAddressIP4, RemotePort, DomainName])
```

Queries are untested: tune before use.

## Sources

1. PaperCut (24 Dec 2026): <https://www.papercut.com/kb/Main/advance-notice-papercut-ng-mf-security-update-scheduled-for-tuesday-29-december-2026/>
2. Tenable (24 Dec 2026, updated 25 Dec): <https://www.tenable.com/blog/frequently-asked-questions-about-papercut-ngmf-zero-day-vulnerabilities>
3. BleepingComputer (24 Dec 2026): <https://www.bleepingcomputer.com/news/security/papercut-ng-mf-servers-targeted-in-ai-assisted-zero-day-attacks/>
4. Field Effect (24 Dec 2026): <https://fieldeffect.com/blog/active-exploitation-of-zero-day-vulnerabilities-in-ngmf-servers>
5. Background on the August intrusion, eSentire (28 Sep 2026): <https://www.esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578>
