---
title: "Hunt Drop 39 | CaravanCrawler: 16 Hours, One Operator"
hypothesis: "If AI agents swept our address space the way CaravanCrawler swept Uzbekistan's in October, we'd see one public IP reach several servers on several services within a day."
attack: [T1595.002, T1190, T1078.001, T1059.001, T1505.003]
dataSources: ["Network events", "Process events", "File events", "Firewall logs"]
languages: [KQL, CQL]
drop: 39
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-30
---

Builds on [Intel Drop 102](/intel/intel-drop-102-ai-agents-work-through-a-whole-country-i/).

## The hypothesis
If AI agents swept our address space the way CaravanCrawler swept Uzbekistan's in October, we'd see one public IP reach several servers on several services within a day.

## What to hunt
- One public source, three or more servers, three or more ports (T1595.002)
- Redis, MongoDB, Consul and admin pages accepting public connections (T1190, T1078.001)
- Exchange workers starting PowerShell, or new ASPX files (T1059.001, T1505.003)

## Business risk
The agents logged access to 37 systems, mostly through known flaws, default passwords and open databases. Those results weren't independently verified, but the gaps are common ones.
Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH

## Tune & triage
Internet scanners will flood the first run. Allow-list the ones you know, then look hardest at any source that also hit a database port.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// ============================================================
// Hunt Drop #39 | CaravanCrawler AI-agent sweep | Microsoft Defender XDR
// Builds on Intel Drop #102
// UNTESTED in a live tenant: test and tune before use. Window: last 14 days.
// Run each query on its own.
// ============================================================

// ------------------------------------------------------------
// HUNT 1: One public source reaching many servers on many services
// ATT&CK: T1595.002 (from the source report)
// Hypothesis: an AI-agent sweep shows up as one public IP opening accepted connections
//   to several of our servers on several different service ports within a day.
// Expected noise: high at first. Search-engine scanners, uptime monitors and your own
//   vulnerability scanner do the same. Add them to KnownScanners, then raise thresholds.
// Note: Defender only sees connections that reach an onboarded device. Behind NAT, a proxy
//   or a load balancer the source is hidden: run the same logic on firewall logs.
// ------------------------------------------------------------
let lookback = 14d;
let KnownScanners = dynamic([]);   // your approved scanner and monitoring IPs
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "InboundConnectionAccepted" and RemoteIPType == "Public"
| where not(RemoteIP in (KnownScanners))
| summarize Servers = dcount(DeviceId), Services = dcount(LocalPort), Events = count(),
    Ports = make_set(LocalPort, 25), Names = make_set(DeviceName, 25),
    FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by RemoteIP, Day = bin(Timestamp, 1d)
| where Servers >= 3 and Services >= 3
| order by Services desc, Servers desc

// ------------------------------------------------------------
// HUNT 2: Data stores and admin services accepting public connections
// ATT&CK: T1190, T1078.001 (from the source report)
// Hypothesis: the agents got in through open Redis, MongoDB and Consul, and through default
//   credentials on brokers, storage and admin pages. Any of ours that accept a public
//   connection are the same kind of target.
// Expected noise: medium. 8080, 9000 and 5432/3306 can be ordinary published apps.
// Ports are common defaults (analyst choice). Add your own non-default ports.
// ------------------------------------------------------------
let lookback = 14d;
let RiskyPorts = dynamic([445, 3306, 5432, 5672, 6379, 8080, 8500, 9000, 15672, 27017]);
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "InboundConnectionAccepted" and RemoteIPType == "Public"
| where LocalPort in (RiskyPorts)
| summarize PublicSources = dcount(RemoteIP), Events = count(),
    Processes = make_set(InitiatingProcessFileName, 10),
    FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by DeviceName, LocalPort
| order by PublicSources desc

// ------------------------------------------------------------
// HUNT 3A: Exchange worker or data store starting a shell
// ATT&CK: T1190, T1059.001 (from the source report)
// Hypothesis: where an exposed service was exploited, the service process starts a shell.
// Expected noise: low for Exchange. Consul health checks, RabbitMQ (beam.smp) and
//   database backup jobs can start sh or bash: baseline those command lines.
// ------------------------------------------------------------
let lookback = 14d;
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where (InitiatingProcessFileName =~ "w3wp.exe"
        and InitiatingProcessCommandLine matches regex @"(?i)MSExchange\w*AppPool"
        and FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe"))
    or (InitiatingProcessFileName in~ ("redis-server", "mongod", "consul", "beam.smp", "postgres", "mysqld")
        and FileName in~ ("sh", "bash", "dash", "curl", "wget", "python3", "perl"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp desc

// ------------------------------------------------------------
// HUNT 3B: New ASPX files in Exchange web folders
// ATT&CK: T1505.003 (analyst mapping; follow-on seen in past ProxyShell cases)
// Hypothesis: ProxyShell access is often turned into a web shell in these folders.
// Expected noise: low. Exchange cumulative updates rewrite many ASPX files at once.
// ------------------------------------------------------------
let lookback = 14d;
DeviceFileEvents
| where Timestamp > ago(lookback)
| where FileName endswith ".aspx" or FileName endswith ".aspx.req"
| where FolderPath contains @"\inetpub\wwwroot\aspnet_client\"
    or FolderPath contains @"\HttpProxy\owa\auth\"
    or FolderPath contains @"\HttpProxy\ecp\auth\"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

// ------------------------------------------------------------
// IOC SWEEP: published operator server
// The campaign ran 12-13 Oct 2026. That is outside the 30 days Advanced Hunting keeps by
// default, so run the same check in your SIEM or firewall archive back to 12 Oct 2026.
// Expected noise: low, but this is a rented cloud server and may be reassigned.
// ------------------------------------------------------------
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP has "157.230.117.70"
| summarize Events = count(), Ports = make_set(LocalPort, 25), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by DeviceName, ActionType, RemoteIP
```

## CrowdStrike Falcon (CQL)

```
// ============================================================
// Hunt Drop #39 | CaravanCrawler AI-agent sweep | CrowdStrike Falcon (CQL)
// Builds on Intel Drop #102
// UNTESTED in a live tenant: test and tune before use.
// Set the time picker as stated per query. Run each query on its own.
// ============================================================

// ------------------------------------------------------------
// HUNT 1: One public source reaching many servers on many services
// ATT&CK: T1595.002 (from the source report)
// Hypothesis: an AI-agent sweep shows up as one public IP opening accepted connections
//   to several of our servers on several different service ports.
// Time picker: run one day at a time across the last 14 days.
// Expected noise: high at first. Internet scanners, uptime monitors and your own scanner
//   do the same. Exclude them, then raise the thresholds.
// ------------------------------------------------------------
#event_simpleName=NetworkReceiveAcceptIP4
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"])
| groupBy([RemoteAddressIP4], function=[count(aid, distinct=true, as=Servers), count(LocalPort, distinct=true, as=Services), collect([LocalPort], limit=25), max(@timestamp, as=LastSeen)])
| Servers >= 3
| Services >= 3
| formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, as=LastSeen)
| sort(Services, order=desc, limit=200)

// ------------------------------------------------------------
// HUNT 2: Data stores and admin services accepting public connections
// ATT&CK: T1190, T1078.001 (from the source report)
// Hypothesis: the agents got in through open Redis, MongoDB and Consul, and through default
//   credentials on brokers, storage and admin pages. Ours are the same kind of target.
// Time picker: last 14 days. Expected noise: medium (8080, 9000, 5432, 3306).
// Ports are common defaults (analyst choice). Add your own non-default ports.
// ------------------------------------------------------------
#event_simpleName=NetworkReceiveAcceptIP4
| in(LocalPort, values=["445", "3306", "5432", "5672", "6379", "8080", "8500", "9000", "15672", "27017"])
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"])
| groupBy([ComputerName, LocalPort], function=[count(as=Accepts), count(RemoteAddressIP4, distinct=true, as=PublicSources)])
| sort(PublicSources, order=desc, limit=200)

// ------------------------------------------------------------
// HUNT 3A: IIS worker or data store starting a shell
// ATT&CK: T1190, T1059.001 (from the source report)
// Hypothesis: where an exposed service was exploited, the service process starts a shell.
// Time picker: last 14 days. Falcon's ProcessRollup2 has no parent command line, so the
//   Exchange app pool is not visible here: limit the w3wp.exe leg to your Exchange hosts.
// UNVERIFIED: parent names redis-server, mongod, consul, beam.smp, postgres, mysqld are the
//   usual Linux binary names; confirm how ParentBaseFileName shows them in your tenant.
// Expected noise: low on Exchange; Consul checks and backup jobs can start sh or bash.
// ------------------------------------------------------------
#event_simpleName=ProcessRollup2
| case {
    event_platform=Win ParentBaseFileName=/^w3wp\.exe$/i FileName=/^(cmd|powershell|pwsh|powershell_ise)\.exe$/i | Lead := "IIS worker started a shell";
    event_platform=Lin ParentBaseFileName=/^(redis-server|mongod|consul|beam\.smp|postgres|mysqld)$/ FileName=/^(sh|bash|dash|curl|wget|python3|perl)$/ | Lead := "data store started a shell or downloader";
  }
| table([@timestamp, ComputerName, Lead, UserName, ParentBaseFileName, FileName, CommandLine], limit=1000)

// ------------------------------------------------------------
// HUNT 3B: New ASPX files in Exchange web folders
// ATT&CK: T1505.003 (analyst mapping; follow-on seen in past ProxyShell cases)
// Time picker: last 14 days. Expected noise: low outside Exchange updates.
// ------------------------------------------------------------
#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten)$/ event_platform=Win
| TargetFileName=/\.aspx(\.req)?$/i
| TargetFileName=/\\(aspnet_client|HttpProxy\\(owa|ecp)\\auth)\\/i
| groupBy([ComputerName, TargetFileName], function=[count(as=Writes), max(@timestamp, as=LastSeen)])
| formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, as=LastSeen)

// ------------------------------------------------------------
// IOC SWEEP: published operator server (campaign ran 12-13 Oct 2026)
// Time picker: as far back as your retention allows, ideally to 12 Oct 2026.
// Expected noise: low, but this is a rented cloud server and may be reassigned.
// ------------------------------------------------------------
#event_simpleName=/^(NetworkReceiveAcceptIP4|NetworkConnectIP4)$/ RemoteAddressIP4="157.230.117.70"
| groupBy([ComputerName, #event_simpleName, LocalPort, RemotePort], function=[count(as=Events), max(@timestamp, as=LastSeen)])
| formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, as=LastSeen)
```

Queries are untested: tune before use.

## Sources

1. Group-IB (28 Dec 2026): <https://www.group-ib.com/blog/caravancrawler-ai-agents-uzbekistan/>
2. GBHackers (28 Dec 2026): <https://gbhackers.com/caravancrawler-ai-agents/>
3. Splunk, ProxyShell background (updated 13 May 2026): <https://research.splunk.com/stories/proxyshell/>
4. Sophos, ProxyShell background (updated 23 Sep 2021): <https://www.sophos.com/en-gb/blog/proxyshell-vulnerabilities-in-microsoft-exchange-what-to-do>
