---
title: "Hunt Drop 22 | Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells"
hypothesis: "If an exposed Cacti server with the guest account enabled was hit by the public exploit, the web worker will spawn shells and network tools it never ran before."
attack: [T1190, T1059.004, T1505.003, T1552.001, T1105]
dataSources: ["Process events", "File events", "Network events", "Software inventory"]
languages: [KQL, CQL]
drop: 22
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-11-30
---

Builds on [Intel Drop 53](/intel/intel-drop-53-cacti-4http2shell-zero-day/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 22 | Cacti 4HTTP2SHELL: Hunting Web Workers Turned Shells
Builds on Intel Drop 🧠 53

## The hypothesis
If an exposed Cacti server with the guest account enabled was hit by the public 4HTTP2SHELL exploit, the web or poller account will run commands it never ran before. The chain ends in PHP popen(), so those commands should appear as children of the web worker.

## What to hunt
- Web worker (php-fpm, apache2, httpd) → sh/bash → curl, wget, ncat or /dev/tcp (T1190, T1059.004)
- New .php files under Cacti paths, written by the web account (T1505.003, analyst mapping)
- Shells reading include/config.php for DB and device credentials (T1552.001, analyst mapping)
- Web account pulling tools from the internet (T1105, analyst mapping)

## Business risk
Monitoring servers sit on the management network and hold SNMP and database credentials, so one foothold can expose many devices. As of 28 Nov there is no CVE or patch; guest is off by default, which narrows exposure. Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH (analyst judgement).

## Tune & triage
Cacti legitimately runs scripts via popen, so allow-list known data-input commands and hunt for shells with network tools. On a hit: isolate, check settings_user and poller_item for odd values, disable guest, rotate SNMP and DB credentials.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// HUNT: Cacti 4HTTP2SHELL - web worker -> shell / network tool   | Hunt Drop #22
// ATT&CK: T1190, T1059.004 (analyst mapping)
// Hypothesis: guest-session exploit ends in PHP popen(); commands run as a child of the web worker.
// Expected noise: Cacti data-input scripts legitimately run via sh; allow-list known commands.
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.
let WebWorkers = dynamic(["php","php-fpm","php-fpm7.4","php-fpm8.1","php-fpm8.2","php-fpm8.3","php-cgi","apache2","httpd","nginx"]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ (WebWorkers)
| where FileName in~ ("sh","bash","dash","curl","wget","nc","ncat")
| where ProcessCommandLine has_any ("curl","wget","/dev/tcp","ncat","base64","chmod","whoami","uname","/dev/shm","config.php","bash -i")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp desc

// HUNT: new script files in Cacti paths written by the web account   | Hunt Drop #22
// ATT&CK: T1505.003 (analyst mapping; source says a web shell "may be written")
// Expected noise: Cacti upgrades/plugin installs by an admin or package manager.
// UNTESTED. ActionType values FileCreated/FileModified not enumerated on the Learn page (UNVERIFIED).
DeviceFileEvents
| where Timestamp > ago(14d)
| where ActionType in ("FileCreated","FileModified")
| where FolderPath has "cacti"
| where FileName matches regex @"(?i)\.(php[0-9]?|phtml|phar|sh)$"
| where InitiatingProcessAccountName in~ ("www-data","apache","nginx","www")
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc

// HUNT: web-account egress from shells / transfer tools   | Hunt Drop #22
// ATT&CK: T1105, T1071 (analyst mapping)
// Expected noise: legitimate update checks by curl/wget from cron-like web jobs.
// UNTESTED. ActionType "ConnectionSuccess" not enumerated on the Learn page (UNVERIFIED). IPv6 peers are not matched (ipv4_is_private is null for IPv6).
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where ActionType == "ConnectionSuccess"
| where InitiatingProcessAccountName in~ ("www-data","apache","nginx","www")
| where InitiatingProcessFileName in~ ("sh","bash","dash","curl","wget","nc","ncat","python3","perl")
| where ipv4_is_private(RemoteIP) == false
| summarize Conns = count(), Peers = make_set(RemoteIP, 10), Ports = make_set(RemotePort, 10) by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Conns desc

// SCOPING: which hosts run Cacti?   | Hunt Drop #22
// UNTESTED. Column names DeviceName/SoftwareName/SoftwareVersion on DeviceTvmSoftwareInventory NOT re-verified this run (table name confirmed only). Tarball installs will not appear.
DeviceTvmSoftwareInventory
| where SoftwareName has "cacti"
| project DeviceName, SoftwareName, SoftwareVersion
```

## CrowdStrike Falcon (CQL)

```
// HUNT: Cacti 4HTTP2SHELL - web worker -> shell / network tool   | Hunt Drop #22
// ATT&CK: T1190, T1059.004 (analyst mapping)
// Hypothesis: guest-session exploit ends in PHP popen(); commands run as a child of the web worker.
// Expected noise: Cacti data-input scripts run via sh; allow-list known commands.
// UNTESTED: set the Falcon time picker to the last 14 days; test and tune before use.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm.*|php-cgi|apache2|httpd|nginx)$/i
| ImageFileName=/\/(sh|bash|dash|curl|wget|nc|ncat)$/i
| CommandLine=/(curl|wget|\/dev\/tcp|ncat|base64|chmod|whoami|uname|\/dev\/shm|config\.php|bash\s+-i)/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, aid])
| sort(@timestamp, order=desc, limit=200)
// UNVERIFIED: UserName on Linux ProcessRollup2 (not shown in docs read this run); drop it if empty.

// HUNT: web worker -> sh -> download/transfer tool (popen chain)   | Hunt Drop #22
// ATT&CK: T1059.004, T1105 (analyst mapping)
// Expected noise: package/update scripts started by the web stack.
// UNTESTED: last 14 days in the time picker.
#event_simpleName=ProcessRollup2 event_platform=Lin
| GrandParentBaseFileName=/^(php|php-fpm.*|php-cgi|apache2|httpd|nginx)$/i
| in(ParentBaseFileName, values=["sh","bash","dash"])
| ImageFileName=/\/(curl|wget|nc|ncat)$/i
| groupBy([ComputerName, ImageFileName], function=[count(), collect([CommandLine])])
| sort(_count, order=desc, limit=100)

// HUNT: shells reading Cacti config or writing scripts into Cacti paths   | Hunt Drop #22
// ATT&CK: T1552.001, T1505.003 (analyst mapping)
// Expected noise: admin maintenance; filter by parent = web worker.
// UNTESTED: last 14 days. Proxy for file-write telemetry: command-line based only.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(sh|bash|dash)$/i
| CommandLine=/(cat|less|strings|base64|cp|curl|wget)\s.*cacti.*include\/config\.php|(>|tee|-o|-O)\s*\S*cacti\S*\.php/i
| table([@timestamp, ComputerName, ParentBaseFileName, ImageFileName, CommandLine, aid])
| sort(@timestamp, order=desc, limit=200)
```

Queries are untested: tune before use.

## Sources

1. CSA AI Safety Initiative (28 Nov 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-cacti-4http2shell-monitoring-plane-zero-da/>
2. The Hacker News (27 Nov 2026): <https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html>
3. BleepingComputer (27 Nov 2026): <https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/>
4. Daily CyberSecurity (26 Nov 2026): <https://securityonline.info/cacti-zero-day-rce-4http2root-poc/>
