---
title: "Hunt Drop 27 | NemesIIS: When w3wp.exe Starts Talking Back"
hypothesis: "If NemesIIS (CVE-2026-142748) reached our IIS servers, w3wp.exe spawns cmd.exe or recon tools within seconds of a crafted request, and follow-on tooling lands under Windows Temp or ProgramData."
attack: [T1190, T1059.003, T1033, T1552.001, T1068, T1562.001, T1505.003, T1496.001]
dataSources: ["Process events", "File events", "Network events"]
languages: [KQL, CQL]
drop: 27
risk: { likelihood: 5, impact: 4 }
status: published
date: 2026-12-11
---

Builds on [Intel Drop 71](/intel/intel-drop-71-nemesiis-iis-exploited-within-hours/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 27 | NemesIIS: When w3wp.exe Starts Talking Back
Builds on Intel Drop 🧠 71

## The hypothesis
If NemesIIS (CVE-2026-142748) reached our IIS servers, attacker commands run as the app pool identity: w3wp.exe spawns cmd.exe or recon tools within seconds of a crafted request, and follow-on tooling lands under Windows\Temp or ProgramData.

## What to hunt
- w3wp.exe → cmd / whoami / hostname / PowerShell / certutil (T1190, T1059.003, T1033)
- Output staged to Windows\Temp\o_<6 chars>.txt and searches for machineKey and connection strings (T1552.001)
- GodPotato-style privilege escalation and Defender exclusions (T1068, T1562.001)
- Web shells and miners in aspnet_client and ProgramData\netsvc (T1505.003, T1496.001)

## Business risk
Exposed IIS in a government or critical-infrastructure estate means code execution, a stolen machineKey that can outlive the patch, and a foothold for ransomware. Risk score: Likelihood 5 × Impact 4 = 20/25, CRITICAL (analyst judgement, same as Intel Drop 🧠 71).

## Tune & triage
Allow-list app pools that legitimately shell out. On a hit: isolate the host, keep IIS logs and o_*.txt files, hunt for web shells, rotate credentials and regenerate machineKeys.

**Risk: 20/25 CRITICAL** (likelihood 5 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// UNTESTED in a live tenant. Test and tune before any production use. Hunting, not detection.
// ===== Hunt Drop #27 | H1: IIS worker process spawns shell / recon tools =====
// ATT&CK (analyst mapping; source lists none): T1190, T1059.003, T1059.001, T1033, T1082, T1016, T1049, T1057, T1105
// Hypothesis: NemesIIS (CVE-2026-142748) runs attacker commands as the app pool identity: w3wp.exe starts cmd.exe / whoami / hostname / PowerShell.
// Expected noise: apps that legitimately shell out (backup, report, deploy jobs). Allow-list by app pool (InitiatingProcessCommandLine) and command.
// Window: 14 days.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","whoami.exe","hostname.exe","net.exe","net1.exe","ipconfig.exe","tasklist.exe","netstat.exe","route.exe","certutil.exe","findstr.exe","curl.exe","bitsadmin.exe","wscript.exe","cscript.exe","mshta.exe")
| summarize Events=count(), DistinctTools=dcount(FileName), Tools=make_set(FileName, 20), FirstSeen=min(Timestamp), LastSeen=max(Timestamp), SampleCmd=take_any(ProcessCommandLine) by DeviceName, AccountName, AppPool=InitiatingProcessCommandLine
| order by DistinctTools desc, Events desc

// ===== H2: command-line markers (output staging, secret search, privesc, Defender exclusion) =====
// ATT&CK (analyst): T1059.003, T1552.001, T1068, T1105, T1562.001
// Hypothesis: loader writes command output to C:\Windows\TEMP\o_<6 chars>.txt; operators search web roots for machineKey / connection strings, fetch GodPotato with certutil, add Defender exclusions.
// Expected noise: low for o_ redirects and GodPotato; admins running findstr for connectionString; legitimate Add-MpPreference by IT.
// Window: 14 days.
DeviceProcessEvents
| where Timestamp > ago(14d)
| where ProcessCommandLine matches regex @"(?i)(>\s*\S*\\o_[A-Za-z0-9]{6}\.txt|NEMESIIS-RCE|set /a 12345678-1|findstr\s.*(machineKey|connectionString|AWS_ACCESS_KEY_ID)|GodPotato|certutil.*(urlcache|split|-f)\s.*\.exe|Add-MpPreference.*Exclusion)"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessParentFileName, FileName, ProcessCommandLine
| order by Timestamp desc

// ===== H3: files dropped after exploitation (web shells, miners, persistence) =====
// ATT&CK (analyst): T1505.003, T1496.001, T1547.001, T1068
// Hypothesis: small keyed _vti_<6hex>.aspx shells under aspnet_client / system_web / Config / App_Start; ProgramData\netsvc\netsvc.exe miner; Windows\Temp svchost.exe / gp.exe; Startup MicrosoftEdgeUpdate.cmd.
// Expected noise: low; hunt on a server estate, not workstations. Note: some shells may be backdated, so rely on FileCreated events, not file timestamps.
// Window: 14 days. ActionType value FileCreated is not listed on the Learn column page (UNVERIFIED value, widely used).
DeviceFileEvents
| where Timestamp > ago(14d)
| where ActionType == "FileCreated"
| where (FileName matches regex @"(?i)^_vti_[0-9a-f]{6}\.aspx$" and FolderPath matches regex @"(?i)\\(aspnet_client|system_web|Config|App_Start)(\\|$)")
    or FolderPath startswith @"C:\ProgramData\netsvc"
    or (FileName in~ ("svchost.exe","gp.exe") and FolderPath startswith @"C:\Windows\Temp")
    or FileName in~ ("MicrosoftEdgeUpdate.cmd","nm-helper.exe","FinalNimAgent.exe")
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

// ===== H4 (optional IOC sweep): published network indicators (Huntress, 10 Dec update) =====
// ATT&CK (analyst): T1071, T1105. Infrastructure rotates: absence proves little. Real strings are used so the query works.
let iocIPs = dynamic(["129.226.91.205","38.102.85.181","45.39.198.18","149.56.17.168","134.255.225.217","38.242.137.130","180.71.194.241","59.96.60.100","149.104.111.71","132.243.175.158","104.243.43.115"]);
let iocHosts = dynamic(["td-pool-01.f1push-eino.workers.dev","c05.45-39-198-18.sslip.io","kaquanhao.oss-cn-hongkong.aliyuncs.com"]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteIP in (iocIPs) or RemoteUrl has_any (iocHosts)
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
# UNTESTED in a live tenant. Test and tune before any production use. Hunting, not detection.
# Set the Falcon time picker to the last 14 days (7-14 day window) before running each query.
# ===== Hunt Drop #27 | H1: IIS worker process spawns shell / recon tools =====
# ATT&CK (analyst mapping): T1190, T1059.003, T1059.001, T1033, T1082, T1016, T1049, T1057, T1105
# Hypothesis: NemesIIS runs attacker commands as the app pool identity: w3wp.exe -> cmd / whoami / hostname / PowerShell.
# Expected noise: apps that legitimately shell out. Allow-list by ComputerName and CommandLine.
#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^w3wp\.exe$/i
| FileName=/^(cmd|powershell|pwsh|whoami|hostname|net|net1|ipconfig|tasklist|netstat|route|certutil|findstr|curl|bitsadmin|wscript|cscript|mshta)\.exe$/i
| groupBy([aid, ComputerName], function=[count(as=Events), count(FileName, distinct=true, as=DistinctTools), collect([FileName]), min(@timestamp, as=First), max(@timestamp, as=Last)], limit=max)
| sort(DistinctTools, order=desc)

# ===== H2: command-line markers (o_ output staging, secret search, GodPotato, Defender exclusion) =====
# ATT&CK (analyst): T1059.003, T1552.001, T1068, T1105, T1562.001
# Expected noise: admins running findstr for connectionString; legitimate Add-MpPreference.
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/(>\s*\S*\\o_[A-Za-z0-9]{6}\.txt|NEMESIIS-RCE|set \/a 12345678-1|findstr\s.*(machineKey|connectionString|AWS_ACCESS_KEY_ID)|GodPotato|certutil.*(urlcache|split|-f)\s.*\.exe|Add-MpPreference.*Exclusion)/i
| table([@timestamp, ComputerName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

# ===== H3: dropped payloads that execute (miner / relay / GodPotato paths) =====
# ATT&CK (analyst): T1496.001, T1068, T1105
# Note: .aspx web shells and .cmd Startup files are not process events, so use the Defender file hunt or Falcon file-write events (field names UNVERIFIED here, not used).
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\(ProgramData\\netsvc\\netsvc|Windows\\Temp\\(svchost|gp)|nm-helper|FinalNimAgent)\.exe$/i
| table([@timestamp, ComputerName, ParentBaseFileName, ImageFileName, CommandLine], limit=200)

# ===== H4 (optional IOC sweep): published network indicators (Huntress, 10 Dec update) =====
# ATT&CK (analyst): T1071, T1105. Real strings used so the query works; infrastructure rotates.
#event_simpleName=NetworkConnectIP4
| in(field=RemoteAddressIP4, values=["129.226.91.205","38.102.85.181","45.39.198.18","149.56.17.168","134.255.225.217","38.242.137.130","180.71.194.241","59.96.60.100","149.104.111.71","132.243.175.158","104.243.43.115"])
| table([@timestamp, aid, ComputerName, RemoteAddressIP4, RemotePort, ContextProcessId], limit=200)

#event_simpleName=DnsRequest
| in(field=DomainName, values=["td-pool-01.f1push-eino.workers.dev","c05.45-39-198-18.sslip.io","kaquanhao.oss-cn-hongkong.aliyuncs.com"])
| table([@timestamp, aid, ComputerName, DomainName, ContextProcessId], limit=200)
```

Queries are untested: tune before use.

## Sources

1. Huntress (updated 10 Dec 2026): <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet>
2. Tenable (9 Dec 2026, updated 10 Dec): <https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework>
3. Akamai (8 Dec 2026): <https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis>
