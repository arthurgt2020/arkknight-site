---
title: "Hunt Drop 32 | Valid Secret, Wrong Network: Hunting Storm-3429 in Entra ID"
hypothesis: "If secrets shared with Ivanti's cloud ITSM were used against our tenant, an ITSM-linked app signed in from a network it had never used, then queried Microsoft Graph."
attack: [T1078.004, T1199, T1087.004, T1114.002, T1098.001]
dataSources: ["Entra ID app sign-ins", "Microsoft Graph activity", "Entra ID audit logs", "Network events"]
languages: [KQL, CQL]
drop: 32
risk: { likelihood: 4, impact: 4 }
status: published
date: 2026-12-23
---

Builds on [Intel Drop 89](/intel/intel-drop-89-ivanti-itsm-integration-secrets-storm-3429/).

## The hypothesis
If secrets shared with Ivanti's cloud ITSM were used against our tenant, an ITSM-linked app signed in from a network it had never used, then queried Microsoft Graph. No user is involved, so no MFA prompt appears.

## What to hunt (from 17 December)
- ITSM-linked apps signing in from new IPs, especially alongside invalid-secret errors (T1078.004, T1199)
- The same apps reading users, directory roles and tenant details in Graph (T1087.004)
- Graph calls to mail folders and messages, starting with service desk mailboxes (T1114.002)
- New secrets, owners or permission grants on those apps (T1098.001)

## Business risk
ITSM integrations can hold mail and directory permissions, so one stolen secret may expose mailboxes without touching an employee account. GCC organisations using the hosted service, directly or through a provider, should treat shared secrets as compromised until rotated.
Risk score: Likelihood 4 × Impact 4 = 16/25, CRITICAL (analyst judgement)

## Tune & triage
Baseline each app for up to 30 days before judging a new IP. An IP match alone does not confirm compromise. After rotating, check that the old secret fails and that nobody added a new one.

**Risk: 16/25 CRITICAL** (likelihood 4 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// =====================================================================
// HUNT DROP #32 | Storm-3429: abused Ivanti ITSM integration secrets
// Builds on Intel Drop #89 | Microsoft Defender XDR Advanced Hunting
// UNTESTED in a live tenant. Test and tune before use. Hunting only.
// Window: runs from 17 Dec 2026 (first activity, per Ivanti) with a
// baseline of up to 30 days. Advanced Hunting keeps 30 days, so the
// 17 Dec events start to age out around 16 Jan 2027. Export early.
// NameHint is a starting guess. Replace it with your own list of app
// IDs that were ever shared with Ivanti ITSM.
// =====================================================================

// === H1 | ITSM-linked app signs in from an IP outside its baseline
// ATT&CK: T1078.004, T1199
// Hypothesis: a stolen but valid app secret is used from a network the
//   integration never used before, often next to invalid-secret errors.
// Needs: Entra ID P2 (EntraIdSpnSignInEvents)
// Expected noise: vendor egress changes, DR failover, newly added apps
let HuntStart = datetime(2026-12-17);
let NameHint = @"(?i)(ivanti|itsm|neurons|\bheat\b|service\s?desk)";
let Sp = EntraIdSpnSignInEvents
    | where Timestamp > ago(30d)
    | where coalesce(IsManagedIdentity, false) == false
    | where ServicePrincipalName matches regex NameHint
        or Application matches regex NameHint;
let Baseline = Sp
    | where Timestamp < HuntStart and ErrorCode == 0
    | distinct ApplicationId, IPAddress;
Sp
| where Timestamp >= HuntStart
| join kind=leftanti Baseline on ApplicationId, IPAddress
| summarize Success = countif(ErrorCode == 0),
            BadSecret = countif(ErrorCode in (7000215, 7000222)),
            FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Resources = make_set(ResourceDisplayName, 10),
            Agents = make_set(UserAgent, 5)
    by ApplicationId, ServicePrincipalName, IPAddress, Country
| extend Lead = case(
    Success > 0 and BadSecret > 0, "1 - bad secret and success",
    Success > 0 and Country in ("HK", "CN", "SG"), "2 - success from reported region",
    Success > 0, "3 - success from new IP",
    "4 - failures only")
| order by Lead asc, FirstSeen asc

// === H2 | ITSM-linked app reads directory and mailbox data in Graph
// ATT&CK: T1087.004, T1114.002
// Hypothesis: after sign-in the app calls Graph for tenant details,
//   users, directory roles, mail folders and messages.
// Needs: GraphAPIAuditEvents populated in the tenant
// Expected noise: normal ticket-by-email polling of a few mailboxes
let HuntStart = datetime(2026-12-17);
let NameHint = @"(?i)(ivanti|itsm|neurons|\bheat\b|service\s?desk)";
let ItsmApps = EntraIdSpnSignInEvents
    | where Timestamp > ago(30d)
    | where ServicePrincipalName matches regex NameHint
        or Application matches regex NameHint
    | distinct ApplicationId;
GraphAPIAuditEvents
| where Timestamp >= HuntStart
| where ApplicationId in (ItsmApps)
| extend Path = tolower(tostring(parse_url(RequestUri).Path))
| extend Area = case(
    Path has_any ("messages", "mailfolders"), "Mailbox",
    Path has "directoryroles", "Privileged roles",
    Path has "organization", "Tenant details",
    Path has "users", "Users",
    "Other")
| where Area != "Other"
| extend Mailbox = iff(Area == "Mailbox", extract(@"/users/([^/]+)/", 1, Path), "")
| summarize Requests = count(),
            Areas = make_set(Area),
            Mailboxes = dcountif(Mailbox, isnotempty(Mailbox)),
            SearchCalls = countif(RequestUri contains "$search"),
            Denied = countif(ResponseStatusCode in ("401", "403")),
            Sample = make_set(Path, 10)
    by ApplicationId, ServicePrincipalId, IpAddress, bin(Timestamp, 1h)
| where array_length(Areas) >= 2 or Mailboxes >= 5 or SearchCalls > 0
| order by Requests desc

// === H3 | New credentials, owners or grants on applications
// ATT&CK: T1098.001 (T1098.003 for role and permission grants)
// Hypothesis: the actor adds its own credential or permission so access
//   survives rotation of the stolen secret.
// Needs: Defender for Cloud Apps with the Microsoft 365 connector
// Expected noise: admins rotating secrets this week, on Ivanti's advice.
//   Match every hit to a change ticket.
let HuntStart = datetime(2026-12-17);
let NameHint = @"(?i)(ivanti|itsm|neurons|\bheat\b|service\s?desk)";
CloudAppEvents
| where Timestamp >= HuntStart
| where ActionType has_any (
    "Add service principal credentials",
    "Certificates and secrets management",
    "Add owner to application",
    "Add owner to service principal",
    "Add app role assignment to service principal",
    "Add delegated permission grant",
    "Consent to application")
| extend ItsmLinked = tostring(RawEventData) matches regex NameHint
| extend DoneByApp = AccountType =~ "Application"
| project Timestamp, ActionType, ItsmLinked, DoneByApp, AccountDisplayName,
          AccountObjectId, IPAddress, CountryCode, ObjectName, ObjectId,
          UserAgent, RawEventData
| order by ItsmLinked desc, DoneByApp desc, Timestamp asc

// === IOC | Sweep for the 23 suspect IPs published by Ivanti
// ATT&CK: T1078.004
// An IP match alone does not confirm compromise (Nomios). The actor has
// also used infrastructure that is not on this list.
let HuntStart = datetime(2026-12-17);
let BadIps = dynamic([
    "43.129.162.44","43.132.115.221","43.132.131.52","43.132.192.10",
    "43.132.193.105","43.132.198.185","43.135.15.21","43.135.19.148",
    "43.135.41.35","43.135.87.132","43.154.207.124","43.159.193.195",
    "43.162.132.81","43.162.133.89","43.162.217.241","101.32.72.225",
    "101.32.76.2","101.32.202.214","101.32.207.229","119.28.10.96",
    "124.156.107.54","129.226.67.248","150.109.104.46"]);
union isfuzzy=true
    (EntraIdSpnSignInEvents
        | where Timestamp >= HuntStart and IPAddress in (BadIps)
        | project Timestamp, Source = "App sign-in", IP = IPAddress,
                  Who = ServicePrincipalName, Detail = tostring(ErrorCode)),
    (EntraIdSignInEvents
        | where Timestamp >= HuntStart and IPAddress in (BadIps)
        | project Timestamp, Source = "User sign-in", IP = IPAddress,
                  Who = AccountUpn, Detail = tostring(ErrorCode)),
    (GraphAPIAuditEvents
        | where Timestamp >= HuntStart and IpAddress in (BadIps)
        | project Timestamp, Source = "Graph", IP = IpAddress,
                  Who = ApplicationId, Detail = RequestUri),
    (CloudAppEvents
        | where Timestamp >= HuntStart and IPAddress in (BadIps)
        | project Timestamp, Source = "Cloud app", IP = IPAddress,
                  Who = AccountDisplayName, Detail = ActionType),
    (DeviceNetworkEvents
        | where Timestamp >= HuntStart and RemoteIP in (BadIps)
        | project Timestamp, Source = "Endpoint", IP = RemoteIP,
                  Who = DeviceName, Detail = InitiatingProcessFileName)
| order by Timestamp asc
```

## CrowdStrike Falcon (CQL)

```
// =====================================================================
// HUNT DROP #32 | Storm-3429: abused Ivanti ITSM integration secrets
// Builds on Intel Drop #89 | CrowdStrike Falcon Next-Gen SIEM (CQL)
// UNTESTED in a live tenant. Test and tune before use. Hunting only.
// H1, H3 and the first IOC query need the Microsoft Entra ID data
// connector. Falcon sensor data alone does not contain these events.
// Lines marked UNVERIFIED use a field or event name that could not be
// confirmed in public documentation. Check it in your tenant first.
// =====================================================================

// === H1 | ITSM-linked app signs in from an IP outside its baseline
// ATT&CK: T1078.004, T1199
// Hypothesis: a stolen but valid app secret is used from a new network.
// TIME PICKER: last 30 days. The final filter keeps only app + IP pairs
//   first seen on or after 17 Dec 2026 00:00 UTC (1797465600000).
// Expected noise: vendor egress changes, DR failover, newly added apps
#repo="3pi_microsoft_entra_id"
| event.provider=/SignInLogs/i
| user.email!=*    // app rows carry no user
// servicePrincipalName path below is UNVERIFIED
| App := coalesce([Vendor.properties.servicePrincipalName, Vendor.properties.appDisplayName, Vendor.appDisplayName])
| App=/ivanti|itsm|neurons|\bheat\b|service\s?desk/i
// Vendor.properties.status.errorCode is UNVERIFIED
| Err := coalesce([Vendor.properties.status.errorCode, Vendor.status.errorCode])
| case {
    event.outcome="success" | Result := "success";
    Err=/^7000(215|222)$/ | Result := "bad_secret";
    * | Result := "other"
  }
| groupBy([App, source.ip], function=[count(as=Events), collect([Result, user_agent.original]), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
| FirstSeen >= 1797465600000
| First := formatTime("%Y-%m-%d %H:%M:%S", field=FirstSeen, timezone=Z)
| Last := formatTime("%Y-%m-%d %H:%M:%S", field=LastSeen, timezone=Z)
| table([App, source.ip, Result, Events, First, Last, user_agent.original])

// === H2 | Graph reads by ITSM-linked apps
// No Falcon query is supplied. No public documentation was found for how
// Falcon stores Microsoft Graph activity logs. Use the Defender H2 query.

// === H3 | New credentials, owners or grants on applications
// ATT&CK: T1098.001 (T1098.003 for role and permission grants)
// Hypothesis: the actor adds its own credential or permission.
// TIME PICKER: from 17 Dec 2026, or last 14 days
// Expected noise: secrets being rotated this week, on Ivanti's advice
#Vendor="microsoft" #event.dataset=/entraid\.audit/ #repo!="xdr*"
// Vendor.properties.activityDisplayName is UNVERIFIED
| Activity := coalesce([Vendor.operationName, Vendor.activityDisplayName, Vendor.properties.activityDisplayName])
| Activity=/add service principal credentials|certificates and secrets management|add owner to (application|service principal)|add app role assignment to service principal|add delegated permission grant|consent to application/i
| Actor := coalesce([Vendor.properties.initiatedBy.user.userPrincipalName, Vendor.initiatedBy.user.userPrincipalName, Vendor.initiatedBy.app.displayName])
| Target := coalesce([Vendor.properties.targetResources[0].displayName, Vendor.targetResources[0].displayName])
| table([@timestamp, Activity, Actor, Target, source.ip, user_agent.original], limit=1000)

// === IOC-1 | 23 suspect IPs in Microsoft logs held in Next-Gen SIEM
// TIME PICKER: from 17 Dec 2026, or last 14 days
// An IP match alone does not confirm compromise (Nomios).
#Vendor="microsoft"
| in(field="source.ip", values=["43.129.162.44","43.132.115.221","43.132.131.52","43.132.192.10","43.132.193.105","43.132.198.185","43.135.15.21","43.135.19.148","43.135.41.35","43.135.87.132","43.154.207.124","43.159.193.195","43.162.132.81","43.162.133.89","43.162.217.241","101.32.72.225","101.32.76.2","101.32.202.214","101.32.207.229","119.28.10.96","124.156.107.54","129.226.67.248","150.109.104.46"])
| groupBy([#event.dataset, source.ip], function=[count(as=Events), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])

// === IOC-2 | The same IPs in Falcon sensor network events
// Most useful on servers that host on-premises Ivanti ITSM.
// NetworkReceiveAcceptIP4 (inbound) is UNVERIFIED in public docs.
#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/
| in(field="RemoteAddressIP4", values=["43.129.162.44","43.132.115.221","43.132.131.52","43.132.192.10","43.132.193.105","43.132.198.185","43.135.15.21","43.135.19.148","43.135.41.35","43.135.87.132","43.154.207.124","43.159.193.195","43.162.132.81","43.162.133.89","43.162.217.241","101.32.72.225","101.32.76.2","101.32.202.214","101.32.207.229","119.28.10.96","124.156.107.54","129.226.67.248","150.109.104.46"])
| groupBy([aid, ComputerName, #event_simpleName, RemoteAddressIP4, LocalPort, RemotePort], function=count(as=Events))
```

Queries are untested: tune before use.

## Sources

1. Nomios (21 Dec 2026): <https://www.nomios.co.uk/news-blog/ivanti-itsm-incident-nomios-soc-findings-guidance/>
2. The Hacker News (22 Dec 2026): <https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html>
3. The Hacker News (21 Dec 2026): <https://thehackernews.com/2026/12/ivanti-takes-cloud-itsm-offline-after.html>
4. CyberScoop (22 Dec 2026): <https://cyberscoop.com/ivanti-itsm-cloud-offline-artex-ai-attack-storm-3429/>
5. Cybersecurity Dive (22 Dec 2026): <https://www.cybersecuritydive.com/news/ivanti-suspends-itsm-cloud-services-ai-attacker-steals-creden/886566/>
6. TechTarget (22 Dec 2026): <https://www.techtarget.com/news/ivanti-cloud-itsm-outage-continues-following-security-incident/886593/>
