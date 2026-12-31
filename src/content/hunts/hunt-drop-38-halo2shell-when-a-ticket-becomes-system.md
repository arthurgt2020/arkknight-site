---
title: "Hunt Drop 38 | Halo2Shell: When a Ticket Becomes SYSTEM"
hypothesis: "If Halo2Shell (CVE-2026-160777) got through on a self-hosted HaloPSA server, we'd expect its image renderer, wkhtmltoimage.exe, to start a command shell."
attack: [T1190, T1059.001, T1059.003, T1134.001, T1105, T1571]
dataSources: ["Process events", "File events", "Network events", "IIS logs"]
languages: [KQL, CQL]
drop: 38
risk: { likelihood: 4, impact: 5 }
status: published
date: 2026-12-30
---

Builds on [Intel Drop 101](/intel/intel-drop-101-halopsa-zero-day-hits-self-hosted-server/).

## The hypothesis
If Halo2Shell (CVE-2026-160777) got through on a self-hosted HaloPSA server, we'd expect its image renderer, wkhtmltoimage.exe, to start a command shell. Halo has confirmed attacks on some unpatched servers.

## What to hunt
- wkhtmltoimage.exe starting cmd.exe or PowerShell, then SYSTEM (T1190, T1059.001, T1059.003, T1134.001)
- Scripts and programs staged in Attachments\SentItems (T1105)
- Outbound TCP 4444, the exploit's default callback port (T1571)

## Business risk
MSPs keep support tickets and integration credentials in HaloPSA, so one server can expose many other organisations. Patching won't remove an attacker who's already in.
Risk score: Likelihood 4 × Impact 5 = 20/25, CRITICAL

## Tune & triage
EDR can't see the early database and API-key steps. Check IIS logs for /Attachments/SentItems/ and review Halo's API applications before you call a server clean.

**Risk: 20/25 CRITICAL** (likelihood 4 × impact 5, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// ============================================================
// Hunt Drop #38 | HaloPSA Halo2Shell (CVE-2026-160777) | Microsoft Defender XDR
// Builds on Intel Drop #101
// UNTESTED in a live tenant: test and tune before use. Window: last 14 days.
// Run each query on its own.
// ============================================================

// ------------------------------------------------------------
// HUNT 1: HaloPSA image renderer or SentItems folder starting programs
// ATT&CK: T1190, T1059.001, T1059.003, T1134.001 (analyst mapping)
// Hypothesis: if Halo2Shell reached code execution, wkhtmltoimage.exe starts
//   cmd.exe, then PowerShell and a helper EXE run from Attachments\SentItems.
// Expected noise: low. conhost.exe is excluded because a console program can
//   start it. A WerFault.exe child is only a weak lead (renderer crash).
// Blind spot: ticket, database, API-key and password-reset stages start no process.
// ------------------------------------------------------------
let lookback = 14d;
DeviceProcessEvents
| where Timestamp > ago(lookback)
| extend Lead = case(
    InitiatingProcessFileName =~ "wkhtmltoimage.exe", "1 renderer started a process",
    InitiatingProcessParentFileName =~ "wkhtmltoimage.exe", "2 second-level child of renderer",
    FolderPath contains @"\SentItems\", "3 program ran from SentItems",
    InitiatingProcessFolderPath contains @"\SentItems\", "4 child of a SentItems program",
    ProcessCommandLine matches regex @"(?i)\\SentItems\\[^\s]*\.(ps1|exe)", "5 command line points to SentItems",
    "")
| where isnotempty(Lead)
| where FileName !~ "conhost.exe"
| extend RunsAsSystem = (AccountSid == "S-1-5-18")
| project Timestamp, DeviceName, Lead, RunsAsSystem, AccountName, FileName, FolderPath,
    ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessParentFileName
| order by Timestamp desc

// ------------------------------------------------------------
// HUNT 2: Exploit files staged in Attachments\SentItems
// ATT&CK: T1105, T1070.004 (analyst mapping)
// Hypothesis: the public tool stages web.config, .rxt, .js, .exe and .ps1 files with
//   one-letter + hex names, then deletes them. EDR may keep the write after the file is gone.
// Expected noise: low. Real attachments use other names. Defender does not record
//   every file write, so no result is not proof of a clean server.
// ------------------------------------------------------------
let lookback = 14d;
DeviceFileEvents
| where Timestamp > ago(lookback)
| where FolderPath contains @"\SentItems\"
| where FileName =~ "web.config"
    or FileName matches regex @"(?i)^([tp]-[0-9a-f]+\.rxt|w-[0-9a-f]+\.js|h-[0-9a-f]+\.exe|r-[0-9a-f]+\.ps1)$"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine
| order by Timestamp desc

// ------------------------------------------------------------
// HUNT 3: Published source IPs inbound, or TCP 4444 outbound, on Halo servers
// ATT&CK: T1190, T1571 (analyst mapping)
// Hypothesis: attempts come from the published addresses, and a finished exploit
//   calls back on TCP 4444 (the tool's default; an attacker can change it).
// Expected noise: low to medium. IP hits show an attempt or a version scan, not a compromise.
// Tuning: put your own Halo server names in HaloServers. Behind a proxy or load
//   balancer RemoteIP is the proxy, so check the proxy logs as well.
// ------------------------------------------------------------
let lookback = 14d;
let HaloServers = dynamic([]);   // e.g. dynamic(["halo-web01.contoso.local"]); empty = all devices
let SourceIPs = dynamic(["213.218.161.200","95.139.171.96","69.8.133.250","103.77.192.145"]);
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where array_length(HaloServers) == 0 or DeviceName in~ (HaloServers)
| extend Lead = case(
    RemoteIP has_any (SourceIPs), "published source IP",
    RemotePort == 4444 and ActionType != "InboundConnectionAccepted", "outbound TCP 4444",
    "")
| where isnotempty(Lead)
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
    Actions = make_set(ActionType, 10), Processes = make_set(InitiatingProcessFileName, 10)
    by DeviceName, Lead, RemoteIP, RemotePort, LocalPort
| order by LastSeen desc
```

## CrowdStrike Falcon (CQL)

```
// ============================================================
// Hunt Drop #38 | HaloPSA Halo2Shell (CVE-2026-160777) | CrowdStrike Falcon (CQL)
// Builds on Intel Drop #101
// UNTESTED in a live tenant: test and tune before use.
// Set the time picker to the last 14 days. Run each query on its own.
// ============================================================

// ------------------------------------------------------------
// HUNT 1: HaloPSA image renderer or SentItems folder starting programs
// ATT&CK: T1190, T1059.001, T1059.003, T1134.001 (analyst mapping)
// Hypothesis: if Halo2Shell reached code execution, wkhtmltoimage.exe starts
//   cmd.exe, then PowerShell and a helper EXE run from Attachments\SentItems.
// Expected noise: low. conhost.exe is excluded. UserSid S-1-5-18 = SYSTEM.
// ------------------------------------------------------------
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    ParentBaseFileName=/^wkhtmltoimage\.exe$/i | Lead := "1 renderer started a process";
    ImageFileName=/\\SentItems\\/i | Lead := "2 program ran from SentItems";
    CommandLine=/\\SentItems\\\S*\.(ps1|exe)/i | Lead := "3 command line points to SentItems";
  }
| FileName!=/^conhost\.exe$/i
| table([@timestamp, ComputerName, Lead, UserName, UserSid, ParentBaseFileName, FileName, CommandLine], limit=1000)

// ------------------------------------------------------------
// HUNT 2: Exploit files staged in Attachments\SentItems
// ATT&CK: T1105, T1070.004 (analyst mapping)
// Hypothesis: the public tool stages .js, .exe and .ps1 files with one-letter + hex
//   names, then deletes them. The write event can outlive the file.
// Expected noise: low. These events cover scripts and executables; the .rxt and
//   web.config files may not be recorded, so also check the disk.
// ------------------------------------------------------------
#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten|PeFileWritten|NewExecutableWritten)$/ event_platform=Win
| TargetFileName=/\\SentItems\\/i
| TargetFileName=/\\([tp]-[0-9a-f]+\.rxt|w-[0-9a-f]+\.js|h-[0-9a-f]+\.exe|r-[0-9a-f]+\.ps1|web\.config)$/i
| groupBy([ComputerName, TargetFileName], function=[count(as=Writes), max(@timestamp, as=LastSeen)])
| formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, as=LastSeen)

// ------------------------------------------------------------
// HUNT 3: Published source IPs inbound, or TCP 4444 outbound
// ATT&CK: T1190, T1571 (analyst mapping)
// Hypothesis: attempts come from the published addresses, and a finished exploit
//   calls back on TCP 4444 (the tool's default; an attacker can change it).
// Expected noise: low to medium. Add a ComputerName or host-group filter for your
//   Halo servers. Behind a proxy, RemoteAddressIP4 is the proxy.
// ------------------------------------------------------------
#event_simpleName=/^(NetworkReceiveAcceptIP4|NetworkConnectIP4)$/ event_platform=Win
| case {
    RemoteAddressIP4=/^(213\.218\.161\.200|95\.139\.171\.96|69\.8\.133\.250|103\.77\.192\.145)$/ | Lead := "published source IP";
    #event_simpleName=NetworkConnectIP4 RemotePort=4444 | Lead := "outbound TCP 4444";
  }
| groupBy([ComputerName, Lead, RemoteAddressIP4, RemotePort, LocalPort], function=[count(as=Events), max(@timestamp, as=LastSeen)])
| formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, as=LastSeen)
| sort(Events, order=desc, limit=200)
```

Queries are untested: tune before use.

## Sources

1. Halo (28 Dec 2026): <https://www.usehalo.com/checking-for-a-halo2shell-exploit>
2. Huntress (28 Dec 2026): <https://www.huntress.com/blog/halo2shell-halopsa>
3. Bitdefender (28 Dec 2026): <https://www.bitdefender.com/en-us/blog/businessinsights/halo2shell-managed-service-supply-chain-threat>
4. SecurityWeek (29 Dec 2026): <https://www.securityweek.com/halopsa-zero-day-halo2shell-exploited-one-day-after-disclosure/>
5. The Hacker News (29 Dec 2026): <https://thehackernews.com/2026/12/halo-confirms-hackers-are-exploiting.html>
6. BleepingComputer (28 Dec 2026): <https://www.bleepingcomputer.com/news/security/halopsa-urges-self-hosted-users-to-go-offline-amid-zero-day-attacks/>
