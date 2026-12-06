---
title: "Hunt Drop 24 | Machine-Speed Shells: Hunting AI-Run Linux Intrusions"
hypothesis: "If an AI-assisted operator reached one of our Linux web apps, the first trace will not be a malware alert. It will be a PHP, Java or Node process spawning shells in fast, labelled command batches."
attack: [T1190, T1059.004, T1505.003, T1552.001, T1552.004, T1567.004, T1105]
dataSources: ["Process events", "File events", "Network events", "DNS events"]
languages: [KQL, CQL]
drop: 24
risk: { likelihood: 4, impact: 4 }
status: published
date: 2026-12-04
---

Builds on [Intel Drop 60](/intel/intel-drop-60-ai-assisted-intrusion-13-minutes/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 24 | Hunting AI-Run Linux Intrusions
Builds on Intel Drop 🧠 60

## The hypothesis
If an AI-assisted operator reached one of our Linux web apps, the first trace will not be a malware alert. It will be a PHP, Java or Node process spawning shells in fast, labelled command batches.

## What to hunt
- Web runtime → sh/bash with echo "===" style batches, or a burst of distinct commands in a minute (T1190, T1059.004, T1505.003)
- App-origin reads of .env, wp-config.php, db.inc and authorized_keys (T1552.001, T1552.004)
- curl --data-binary posts to ntfy.sh, plus the published console IOCs (T1567.004, T1105)

## Business risk
Microsoft saw subscriber records queried about seven minutes in and PHP shells on three peer servers within 13. For GCC telecom, government and critical infrastructure estates, one exposed app can mean data exposure and lost control of neighbouring servers before an alert fires. Risk score: Likelihood 4 × Impact 4 = 16/25, CRITICAL (analyst judgement, consistent with Intel Drop 🧠 60).

## Tune & triage
Allow-list deploy and cron wrappers by parent, path and account. On a hit: isolate, preserve evidence, check upload folders, authorized_keys and cron, then rotate DB, service and SSH credentials. Escalate to IR if shell bursts are followed by credential reads or webhook posts.

**Risk: 16/25 CRITICAL** (likelihood 4 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// ===== H1a: App runtime -> shell, labelled command batches =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1190, T1059.004, T1505.003
// Hypothesis: An operator on a PHP/Java/Node app runs labelled, piped shell batches (echo === / ### / ---) through the app process.
// Expected noise: Deploy scripts and admin tooling run from Java/Node; allow-list by parent path and account.
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FolderPath startswith "/"                      // Linux paths only
| where FileName in~ ("sh", "bash", "dash", "zsh")
| where InitiatingProcessFileName matches regex @"^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx)[0-9.]*$"
| where ProcessCommandLine matches regex @"echo\s+(-[a-zA-Z]+\s+)?.{0,3}(===|###|---)"
| summarize Batches = count(), Sample = take_any(ProcessCommandLine)
    by DeviceId, DeviceName, InitiatingProcessFileName, bin(Timestamp, 15m)
| where Batches >= 5
| order by Batches desc

// ===== H1b: Burst of distinct commands from an app runtime =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1190, T1059.004
// Hypothesis: AI-assisted tempo: 20+ distinct command lines per minute from one application runtime.
// Expected noise: Java app servers and CI agents can be chatty; raise the threshold or exclude known parents.
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FolderPath startswith "/"
| where InitiatingProcessFileName matches regex @"^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx)[0-9.]*$"
| summarize DistinctCmds = dcount(ProcessCommandLine), Sample = make_set(ProcessCommandLine, 5)
    by DeviceId, DeviceName, InitiatingProcessFileName, bin(Timestamp, 1m)
| where DistinctCmds >= 20
| order by DistinctCmds desc

// ===== H2: Credential and key file reads from an application context =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1552.001, T1552.004
// Hypothesis: After landing, the operator reads app config, DB credential files and SSH keys using cat/grep/find/head/tar.
// Expected noise: Backup jobs and admin sessions (sh/bash parents) touch these files; scope to service accounts.
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FolderPath startswith "/"
| where InitiatingProcessFileName matches regex @"^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx|sh|bash|dash)[0-9.]*$"
| where FileName in~ ("cat", "grep", "find", "head", "tar")
| where ProcessCommandLine has_any (".env", "db.inc", "credentials.php", "wp-config.php",
    "SerializedSystemIni.dat", "mysql.sql-auth.json", "proftpdpasswd", "id_rsa",
    "authorized_keys", ".netrc", "DB_PASSWORD", "/etc/shadow")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc

// ===== H3a: Public webhook exfiltration (curl --data-binary to ntfy.sh) =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1567.004, T1105
// Hypothesis: A compromised Linux server posts files to a public notification service with curl.
// Expected noise: Legitimate ntfy.sh alerting from ops scripts; allow-list the known hosts and accounts.
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has "ntfy.sh"
| where InitiatingProcessFileName =~ "curl"
| where InitiatingProcessCommandLine has "--data-binary"
| where InitiatingProcessFolderPath startswith "/"       // Linux paths only
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessParentFileName,
    InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort
| order by Timestamp desc

// ===== H3b: IOC sweep (published by Microsoft, 1 Dec 2026) =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1071, T1105 (analyst mapping)
// Hypothesis: Any contact with the published console/download infrastructure means exposure; infrastructure rotates, so treat a miss as weak evidence.
// Expected noise: Low. Extend the list only from the primary report.
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.
let IocIPs = dynamic(["2.26.80.51", "78.47.123.137"]);
let IocDomains = dynamic(["internet-money.xyz"]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteIP in (IocIPs) or RemoteUrl has_any (IocDomains)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine,
    RemoteUrl, RemoteIP, RemotePort, ActionType
| order by Timestamp desc

// ===== H3c (optional): PHP web shell hash sweep =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1505.003
// Hypothesis: The one published web shell hash is present on a Linux host.
// Expected noise: Very low, but SHA256 is usually not populated in Defender tables; a miss proves little.
// UNTESTED in a live tenant: test and tune before use. Window: 14 days.
DeviceFileEvents
| where Timestamp > ago(14d)
| where SHA256 == "9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1"
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName
```

## CrowdStrike Falcon (CQL)

```
// ===== H1a: App runtime -> shell, labelled command batches =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1190, T1059.004, T1505.003
// Hypothesis: An operator on a PHP/Java/Node app runs labelled shell batches through the app process.
// Expected noise: Deploy scripts/admin tooling under Java/Node; allow-list by parent and host group.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: ComputerName may be empty on ProcessRollup2; aid is reliable.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx)[0-9.]*$/i
| ImageFileName=/\/(sh|bash|dash|zsh)$/
| CommandLine=/echo\s+(-[a-zA-Z]+\s+)?.{0,3}(===|###|---)/
| groupBy([aid, ParentBaseFileName], function=[count(as=Batches), collect([ComputerName, CommandLine])])
| Batches >= 5
| sort(Batches, order=desc, limit=200)

// ===== H1b: Burst of commands from an app runtime =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1190, T1059.004
// Hypothesis: AI-assisted tempo: many commands per minute from one app runtime.
// Expected noise: Chatty Java app servers and CI agents; raise the threshold.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: bucket(field=[...]) parameter not confirmed in the docs opened; if it errors, run the query over a 15-minute time picker and drop the bucket line.
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx)[0-9.]*$/i
| bucket(span=1min, field=[aid, ParentBaseFileName], function=count(as=Cmds))
| Cmds >= 20
| sort(Cmds, order=desc, limit=200)

// ===== H2: Credential and key file reads from an application context =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1552.001, T1552.004
// Hypothesis: The operator reads app config, DB credential files and SSH keys.
// Expected noise: Backups/admin shells (sh/bash parents); scope to service accounts via UID_decimal.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// Note: UserName on Linux ProcessRollup2 not confirmed in sources opened; UID_decimal is (CrowdStrike pwnkit hunt).
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php|php-fpm|php-cgi|java|node|httpd|apache2|nginx|sh|bash|dash)[0-9.]*$/i
| ImageFileName=/\/(cat|grep|find|head|tar)$/
| CommandLine=/(\.env|db\.inc|credentials\.php|wp-config\.php|SerializedSystemIni\.dat|mysql\.sql-auth\.json|proftpdpasswd|id_rsa|authorized_keys|\.netrc|DB_PASSWORD|\/etc\/shadow)/i
| table([aid, ComputerName, UID_decimal, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// ===== H3a: DNS to ntfy.sh from Linux hosts =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1567.004
// Hypothesis: A compromised server resolves the public notification service used for webhook exfiltration.
// Expected noise: Legitimate ntfy.sh alerting; allow-list known hosts. CQL cannot see curl arguments here, so pivot to the process tree on a hit.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: DnsRequest coverage on Linux sensors; confirm in your tenant.
#event_simpleName=DnsRequest event_platform=Lin
| DomainName=/(^|\.)ntfy\.sh$/i
| groupBy([aid, DomainName], function=[count(as=Lookups), collect([ComputerName, ContextProcessId])])
| sort(Lookups, order=desc, limit=200)

// ===== H3b: IOC sweep, network (published by Microsoft, 1 Dec 2026) =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1071, T1105 (analyst mapping)
// Hypothesis: Contact with published console/download IPs.
// Expected noise: Low.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
#event_simpleName=NetworkConnectIP4
| in(RemoteAddressIP4, values=["2.26.80.51", "78.47.123.137"])
| table([aid, ComputerName, RemoteAddressIP4, RemotePort, ContextProcessId], limit=1000)

// ===== H3c: IOC sweep, DNS =====
// Hunt Drop 🧠 24 (builds on Intel Drop 🧠 60) | ATT&CK: T1071 (analyst mapping)
// Hypothesis: Resolution of the published console domain.
// Expected noise: Low.
// UNTESTED in a live tenant: test and tune before use. Set the Falcon time picker to the last 14 days.
// UNVERIFIED: DnsRequest / DomainName coverage on your sensor platforms.
#event_simpleName=DnsRequest
| DomainName=/(^|\.)internet-money\.xyz$/i
| table([aid, ComputerName, DomainName, ContextProcessId], limit=1000)
```

Queries are untested: tune before use.

## Sources

1. Threat actors use AI-assisted framework to target Linux systems <https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/>
2. Microsoft Details AI-Assisted ISP Attack That Compromised Three Peer Servers in 13 Minutes <https://thehackernews.com/2026/12/microsoft-details-ai-assisted-isp.html>
3. GBHackers summary <https://gbhackers.com/ai-assisted-linux-attacks/>
4. Hunting pwnkit on Linux <https://www.crowdstrike.com/blog/hunting-pwnkit-local-privilege-escalation-in-linux/>
