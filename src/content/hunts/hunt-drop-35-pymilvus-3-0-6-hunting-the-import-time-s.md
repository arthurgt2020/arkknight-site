---
title: "Hunt Drop 35 | PyMilvus 3.0.6: Hunting the Import-Time Stealer"
hypothesis: "If we pulled the hijacked release, we expect pymilvus 3.0.6 on developer, CI or AI hosts. A repaired copy would send data from Python to a bare IP address."
attack: [T1195.002, T1059.006, T1571, T1041]
dataSources: ["Process events", "File events", "Network events"]
languages: [KQL, CQL]
drop: 35
risk: { likelihood: 2, impact: 4 }
status: published
date: 2026-12-25
---

Builds on [Intel Drop 94](/intel/intel-drop-94-pymilvus-poisoned-ai-library/).

## The hypothesis
A hijacked project bot published a credential stealer in this AI database library. If we pulled it, we expect version 3.0.6 on developer, CI or AI hosts. A repaired copy would send data from Python to a bare IP address.

## What to hunt
- pymilvus 3.0.6 or 3.1.0rc122 in installs, images and caches (T1195.002)
- Python connecting to rare public IPs on unusual ports (T1059.006, T1571)
- A new package install, then a rare destination within the hour (T1041)

## Business risk
It targets cloud, Git, Kubernetes and AI tool credentials. The released code crashes before sending, and no theft is confirmed. Risk score: Likelihood 2 × Impact 4 = 8/25, MEDIUM

## Tune & triage
Allow-list known AI and database servers. Check versions with "pip show", never by importing. Rotate credentials on any host that imported 3.0.6.

**Risk: 8/25 MEDIUM** (likelihood 2 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// =====================================================================
// HUNT DROP #35 - PyMilvus 3.0.6 import-time stealer (builds on Intel Drop #94)
// Platform: Microsoft Defender XDR Advanced Hunting (KQL)
// STATUS: UNTESTED in a live tenant. Test and tune before use. Run each block on its own.
// =====================================================================

// ---------------------------------------------------------------------
// H1 - Where did the malicious release land? (exposure scoping)
// ATT&CK: T1195.002 (analyst mapping)
// Hypothesis: a developer host, CI runner or AI server pulled pymilvus 3.0.6 or 3.1.0rc122.
// Expected noise: Low for BadVersion == true. Unpinned installs are leads to check with
//   "pip show pymilvus" (never import the package to check it).
// Gap: MDE does not record every file written, mainly on Linux. Also search lockfiles,
//   container images, CI caches and internal PyPI mirrors.
// ---------------------------------------------------------------------
let BadRx = @"(?i)pymilvus\W{0,3}(3\.0\.6|3\.1\.0rc122)(\D|$)";
union
  ( DeviceProcessEvents
    | where Timestamp > ago(14d)
    | where ProcessCommandLine has_any ("pymilvus", "langchain-milvus", "milvus-haystack")
    | where ProcessCommandLine has_any ("install", "add", "sync", "download")
    | project Timestamp, DeviceId, DeviceName, Account = AccountName, Source = "Process",
              Evidence = ProcessCommandLine ),
  ( DeviceFileEvents
    | where Timestamp > ago(14d)
    | where FolderPath contains "pymilvus-3.0.6" or FolderPath contains "pymilvus-3.1.0rc122"
         or FileName startswith "pymilvus-3.0.6" or FileName startswith "pymilvus-3.1.0rc122"
    | project Timestamp, DeviceId, DeviceName, Account = InitiatingProcessAccountName, Source = "File",
              Evidence = strcat(FolderPath, " | ", FileName) )
| extend BadVersion = Evidence matches regex BadRx
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Evidence = make_set(Evidence, 10)
    by DeviceName, Account, Source, BadVersion
| order by BadVersion desc, FirstSeen asc

// ---------------------------------------------------------------------
// H2 - Python talking to a bare public IP on an unusual port (behavioural)
// ATT&CK: T1059.006, T1041, T1571 (analyst mapping)
// Hypothesis: a fixed version of this payload would POST from python to a raw IP on 8080.
// Expected noise: Medium. Vector databases, model servers and internal tools on public IPs.
//   Allow-list by RemoteIP + script path. HostCount <= 2 keeps only rare destinations.
// ---------------------------------------------------------------------
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName matches regex @"(?i)^python"
| where RemoteIPType == "Public" and RemotePort !in (53, 80, 443)
| where isempty(RemoteUrl) or RemoteUrl matches regex @"^(https?://)?\d{1,3}(\.\d{1,3}){3}"
| summarize HostCount = dcount(DeviceId), Hosts = make_set(DeviceName, 10), Connections = count(),
            FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            CommandLines = make_set(InitiatingProcessCommandLine, 5)
    by RemoteIP, RemotePort
| where HostCount <= 2
| order by FirstSeen desc

// ---------------------------------------------------------------------
// H3 - New package, then a rare destination within the hour (behavioural)
// ATT&CK: T1195.002, T1059.006, T1041 (analyst mapping)
// Hypothesis: import-time malware runs soon after install, so a rare python destination
//   appears within 60 minutes of a package install on the same host.
// Expected noise: Medium. Test suites and new SDKs contact new hosts for good reasons.
// ---------------------------------------------------------------------
let Installs = DeviceProcessEvents
    | where Timestamp > ago(14d)
    | where ProcessCommandLine matches regex @"(?i)\b(pip3?|uv|poetry|pipenv|conda)\b.{0,80}\b(install|add|sync)\b"
    | summarize InstallCmd = take_any(ProcessCommandLine) by DeviceId, InstallTime = bin(Timestamp, 5m);
let PyNet = DeviceNetworkEvents
    | where Timestamp > ago(14d)
    | where InitiatingProcessFileName matches regex @"(?i)^python" and RemoteIPType == "Public"
    | where not(InitiatingProcessCommandLine matches regex @"(?i)\b(pip3?|poetry|pipenv|conda)\b")
    | where not(RemoteUrl has_any ("pypi.org", "pythonhosted.org", "anaconda.org"));
let RareIPs = PyNet
    | summarize HostCount = dcount(DeviceId) by RemoteIP
    | where HostCount <= 2;
PyNet
| join kind=inner RareIPs on RemoteIP
| join kind=inner Installs on DeviceId
| where Timestamp between (InstallTime .. (InstallTime + 1h))
| summarize FirstEgress = min(Timestamp), InstallCmds = make_set(InstallCmd, 5),
            PyCmds = make_set(InitiatingProcessCommandLine, 5)
    by DeviceName, RemoteIP, RemotePort, RemoteUrl
| order by FirstEgress desc

// ---------------------------------------------------------------------
// IOC sweep - the published collection server
// ATT&CK: T1041 (analyst mapping)
// Hypothesis: a working variant of the payload reached its server.
// Expected noise: None expected. As shipped, the payload fails before it sends, so an empty
//   result does NOT clear a host that imported 3.0.6. Any hit is an incident.
// ---------------------------------------------------------------------
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteIP == "131.162.125.176"
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, RemoteIP, RemotePort, ActionType
| order by Timestamp asc
```

## CrowdStrike Falcon (CQL)

```
// =====================================================================
// HUNT DROP #35 - PyMilvus 3.0.6 import-time stealer (builds on Intel Drop #94)
// Platform: CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (CQL)
// STATUS: UNTESTED in a live tenant. Test and tune before use.
// Run each block as its own query. Time picker: last 14 days for every block.
// UNVERIFIED: ContextBaseFileName on Linux network events (H2, H3), and H3 as a whole.
//   If the field is empty, join to ProcessRollup2 on ContextProcessId = TargetProcessId.
// =====================================================================

// ---------------------------------------------------------------------
// H1 - Where did the malicious release land? (exposure scoping)
// ATT&CK: T1195.002 (analyst mapping)
// Hypothesis: a developer host, CI runner or AI server pulled pymilvus 3.0.6 or 3.1.0rc122.
// Expected noise: Low. Only sees the command line, so an unpinned install does not show the version.
//   Check those hosts with "pip show pymilvus". Never import the package to check it.
// ---------------------------------------------------------------------
#event_simpleName=ProcessRollup2
| CommandLine=/(pymilvus|langchain-milvus|milvus-haystack)/i
| CommandLine=/\b(install|add|sync|download)\b/i
| case {
    CommandLine=/pymilvus\W{0,3}(3\.0\.6|3\.1\.0rc122)(\D|$)/i | BadVersion := "yes";
    * | BadVersion := "check";
  }
| groupBy([ComputerName, event_platform, BadVersion], function=[count(as=Runs), min(@timestamp, as=FirstSeen), collect([CommandLine, ParentBaseFileName])])
| sort(FirstSeen, order=asc)

// ---------------------------------------------------------------------
// H2 - Python talking to a rare public IP on an unusual port (behavioural)
// ATT&CK: T1059.006, T1041, T1571 (analyst mapping)
// Hypothesis: a fixed version of this payload would POST from python to a raw IP on 8080.
// Expected noise: Medium. Vector databases, model servers and tools on public IPs.
//   Allow-list by RemoteAddressIP4. Hosts <= 2 keeps only rare destinations. IPv4 only.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4
| ContextBaseFileName=/^python/i
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"])
| RemotePort!=53 RemotePort!=80 RemotePort!=443
| groupBy([RemoteAddressIP4, RemotePort], function=[count(aid, distinct=true, as=Hosts), count(as=Connections), min(@timestamp, as=FirstSeen), collect([ComputerName, ContextBaseFileName])])
| test(Hosts <= 2)
| sort(FirstSeen, order=desc)

// ---------------------------------------------------------------------
// H3 - New package, then python egress in the same clock hour (behavioural)
// ATT&CK: T1195.002, T1059.006, T1041 (analyst mapping)
// Hypothesis: import-time malware runs soon after install on the same host.
// Expected noise: Medium. Test suites and new SDKs contact new hosts for good reasons.
//   Pairs that cross the hour boundary are missed. Narrow with the H2 rare list.
// ---------------------------------------------------------------------
#event_simpleName=/^(ProcessRollup2|NetworkConnectIP4)$/
| case {
    #event_simpleName=ProcessRollup2 CommandLine=/\b(pip3?|uv|poetry|pipenv|conda)\b.{0,80}\b(install|add|sync)\b/i
      | InstallTime := @timestamp | InstallCmd := CommandLine;
    #event_simpleName=NetworkConnectIP4 ContextBaseFileName=/^python/i RemotePort!=53 RemotePort!=80 RemotePort!=443
      | !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"])
      | EgressTime := @timestamp | Destination := format("%s:%s", field=[RemoteAddressIP4, RemotePort]);
  }
| Hour := formatTime("%Y-%m-%d %H", field=@timestamp)
| groupBy([aid, Hour], function=[min(InstallTime, as=FirstInstall), max(EgressTime, as=LastEgress), collect([ComputerName, InstallCmd, Destination])])
| FirstInstall=* LastEgress=*
| test(LastEgress > FirstInstall)
| sort(LastEgress, order=desc)

// ---------------------------------------------------------------------
// IOC sweep - the published collection server
// ATT&CK: T1041 (analyst mapping)
// Hypothesis: a working variant of the payload reached its server.
// Expected noise: None expected. As shipped, the payload fails before it sends, so an empty
//   result does NOT clear a host that imported 3.0.6. Any hit is an incident.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4 RemoteAddressIP4="131.162.125.176"
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort], function=[count(as=Connections), min(@timestamp, as=FirstSeen)])
| sort(FirstSeen, order=asc)
```

Queries are untested: tune before use.

## Sources

1. Socket (22 Dec 2026): <https://socket.dev/blog/pymilvus-compromise>
2. JFrog Security Research (22 Dec 2026): <https://research.jfrog.com/post/pymilvus-pypi-compromise/>
3. SafeDep (22 Dec 2026): <https://safedep.io/blog/pymilvus-pypi-compromise>
4. Snyk (22 Dec 2026): <https://snyk.io/blog/pymilvus-pypi-compromise-credential-stealer/>
5. Endor Labs (22 Dec 2026): <https://www.endorlabs.com/learn/pymilvus-3-0-6-a-credential-stealer-reached-pypi-through-the-projects-own-merge-bot-and-release-workflow>
6. PyMilvus GitHub issue 4037 (22 Dec 2026): <https://github.com/milvus-io/pymilvus/issues/4037>
7. Cloud Security Alliance (23 Dec 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-pymilvus-release-pipeline-compromise-20261/>
