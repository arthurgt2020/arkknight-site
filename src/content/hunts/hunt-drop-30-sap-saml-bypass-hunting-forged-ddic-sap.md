---
title: "Hunt Drop 30 | SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons"
hypothesis: "If SAP NetWeaver CVE-2026-120017 is being used against our estate, SAML metadata and Fiori requests will be followed by bursts of forged, unsigned SAML responses naming DDIC or SAP*, with no matching IdP sign-in."
attack: [T1190, T1606.002, T1078, T1059]
dataSources: ["Network events", "Process events", "SAP Security Audit Log"]
languages: [KQL, CQL]
drop: 30
risk: { likelihood: 4, impact: 5 }
status: published
date: 2026-12-18
---

Builds on [Intel Drop 83](/intel/intel-drop-83-sap-netweaver-saml-bypass-kev/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 30 | SAP SAML Bypass: Hunting Forged DDIC / SAP* Logons
Builds on Intel Drop 🧠 83

## The hypothesis
If SAP NetWeaver CVE-2026-120017 is being used against our estate, SAML metadata and Fiori requests will be followed by bursts of forged, unsigned SAML responses naming DDIC or SAP*, with no matching IdP sign-in.

## What to hunt
- Bursts of inbound connections from public IPs to SAP ICM ports (T1190, analyst mapping)
- SAML logons for DDIC / SAP* with no IdP event, using the SAP Security Audit Log and IdP sign-ins (T1606.002, T1078, analyst mapping)
- SAP processes spawning shells, curl or wget (T1059, analyst follow-on; sources report no OS-level activity)
Endpoint telemetry only sees the network edge here. The decisive evidence sits in SAP ICM and audit logs.

## Business risk
A forged privileged session could create users, change roles and alter RFC trust across finance and HR systems. Onapsis did not report successful logons. Analyst judgement. Risk score: Likelihood 4 × Impact 5 = 20/25, CRITICAL

## Tune & triage
Scope to SAP hosts and baseline scanners and load balancers. On a hit: pull ICM and audit logs, review new users since 10 Nov, rotate privileged and RFC credentials. Escalate to IR on any DDIC / SAP* SAML logon without an IdP event.

**Risk: 20/25 CRITICAL** (likelihood 4 × impact 5, analyst judgement). Intel confidence: MODERATE. Detection fidelity: LOW.

## Microsoft Defender (KQL)

```kusto
// Hunt Drop #30 - SAP NetWeaver CVE-2026-120017 SAML bypass (builds on Intel Drop #83)
// UNTESTED in a live tenant. Test and tune before use. Window: 14 days.
// Licensing: Defender for Endpoint P2 (Linux/Windows SAP hosts); Entra ID P2 for EntraIdSignInEvents.

// ===== H1: public inbound bursts to SAP ICM ports (T1190, analyst mapping) =====
// Hypothesis: forged-SAML tooling sends rapid requests to the ACS endpoint. EDR sees only TCP, not HTTP paths.
// Expected noise: scanners, load balancers, reverse proxies (the proxy IP will be the RemoteIP). Fidelity: LOW.
// NOTE: ActionType "InboundConnectionAccepted" is not listed on the Microsoft Learn table page; confirm in the portal schema reference.
let SapHosts = dynamic(["sap-host-1","sap-host-2"]);   // set to your SAP hosts
let SapPorts = dynamic([443,8000,44300,50000]);         // set to your ICM HTTP/HTTPS ports
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where DeviceName in~ (SapHosts) and LocalPort in (SapPorts)
| where ActionType == "InboundConnectionAccepted"
| where ipv4_is_private(RemoteIP) == false
| summarize Conns = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by DeviceName, RemoteIP, LocalPort, bin(Timestamp, 5m)
| where Conns >= 20
| order by Conns desc

// ===== H2: SAP process spawning shells/downloaders (T1059, analyst follow-on; NOT observed in sources) =====
// Hypothesis: if a forged privileged session leads to OS command execution, SAP processes spawn shells.
// Expected noise: HIGH. sapstartsrv/disp+work legitimately run scripts. Allow-list known command lines before use.
let SapProcs = dynamic(["disp+work","sapstartsrv","jstart","icman","sapwebdisp","gwrd"]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ (SapProcs) or InitiatingProcessParentFileName in~ (SapProcs)
| where FileName in~ ("sh","bash","dash","zsh","curl","wget","nc","ncat","python","python3","perl","cmd.exe","powershell.exe","pwsh.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessParentFileName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc

// ===== H3: IdP-side sign-in baseline for the SAP SSO app (T1078 / T1606.002, analyst mapping) =====
// Hypothesis: forged SAML logons have NO matching IdP sign-in. This lists real IdP sign-ins per user so you can diff them against
// SAP Security Audit Log SAML logons (esp. DDIC, SAP*, firefighter IDs). The diff is manual / done in your SIEM.
// Expected noise: low; Application name must be set to your SAP enterprise app. ErrorCode == 0 means success (confirm type in schema).
EntraIdSignInEvents
| where Timestamp > ago(14d)
| where Application has "SAP" or ResourceDisplayName has "SAP"
| where ErrorCode == 0
| summarize SignIns = count(), LastSeen = max(Timestamp), IPs = make_set(IPAddress, 10) by AccountUpn, Application
| order by LastSeen desc

// Promotion note: H1 is too generic for a custom detection. H3 plus SAP audit-log ingestion (Sentinel) could become an analytic rule:
// SAML logon by DDIC / SAP* / emergency user with no IdP sign-in within 2 minutes. H2 only after allow-listing, threshold >= 1 per host.
```

## CrowdStrike Falcon (CQL)

```
// Hunt Drop #30 - SAP NetWeaver CVE-2026-120017 SAML bypass (builds on Intel Drop #83)
// UNTESTED in a live tenant. Test and tune before use. Set the Falcon time picker to 14 days.
// Licensing: Falcon Insight / NG-SIEM. Falcon has no IdP telemetry: no CQL for H3 (use SAP audit log + IdP logs).

// ===== H1: public inbound bursts to SAP ICM ports (T1190, analyst mapping). Fidelity LOW =====
// UNVERIFIED: event NetworkReceiveAcceptIP4 and its LocalPort / RemoteAddressIP4 fields not confirmed in a fetched public page.
// cidr() negation form is confirmed in the CrowdStrike community repo (NetworkConnect* example).
#event_simpleName=NetworkReceiveAcceptIP4
| ComputerName=/^sap/i
| LocalPort=/^(443|8000|44300|50000)$/
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"])
| groupBy([ComputerName, RemoteAddressIP4, LocalPort], function=count(as=Conns), limit=max)
| Conns > 20
| sort(Conns, order=desc, limit=100)

// ===== H2: SAP process spawning shells/downloaders (T1059, analyst follow-on; NOT observed in sources) =====
// Expected noise: HIGH (sapstartsrv/disp+work run scripts). Allow-list known command lines.
// UNVERIFIED: UserName on Linux ProcessRollup2.
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(disp\+work|sapstartsrv|jstart|icman|sapwebdisp|gwrd)$/i
| ImageFileName=/(\/|\\)(sh|bash|dash|zsh|curl|wget|nc|ncat|python3?|perl|cmd\.exe|powershell\.exe|pwsh\.exe)$/i
| table([ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine], limit=1000)

// Promotion note: H2 could become a Falcon correlation rule / custom IOA only after allow-listing, threshold >= 1 per SAP host.
```

Queries are untested: tune before use.

## Sources

1. SecurityWeek (16 Dec 2026): <https://www.securityweek.com/max-severity-sap-netweaver-vulnerability-exploited-in-attacks/>
2. Cloud Security Alliance Labs (Dec 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-sap-netweaver-cve-2026-120017-saml-bypass/>
3. GBHackers (Dec 2026): <https://gbhackers.com/critical-sap-netweaver-authentication-bypass-vulnerability>
4. Field Effect (11 Nov 2026 (background)): <https://fieldeffect.com/blog/sap-icm2shell-proxygate-saml2>
