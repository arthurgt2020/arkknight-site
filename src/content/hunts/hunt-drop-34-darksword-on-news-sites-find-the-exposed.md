---
title: "Hunt Drop 34 | DarkSword on News Sites: Find the Exposed iPhones"
hypothesis: "If staff read the hacked news sites on outdated iPhones, we expect old iOS builds in our sign-in logs, and some sessions may continue off the phone."
attack: [T1189, T1071.001, T1539, T1550.004]
dataSources: ["Entra ID sign-ins", "DNS events", "Proxy logs", "Network events", "Device inventory"]
languages: [KQL, CQL]
drop: 34
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-25
---

Builds on [Intel Drop 93](/intel/intel-drop-93-iphone-exploit-kits-trusted-news-sites/).

## The hypothesis
Nine news sites in six countries, including the UAE, served iPhone exploit kits. If staff read them on outdated iPhones, we expect old iOS builds in our sign-in logs, and some sessions may continue off the phone.

## What to hunt
- Work accounts signing in from iOS 18.1.1, 18.4 to 18.6.2 or 18.7 to 18.7.2 (T1189)
- Lookups of the kit's domains, or its "/weifile/" path in proxy logs (T1071.001)
- iPhone sessions reused by a non-iOS client or from a new country (T1539, T1550.004)

## Business risk
The stealer takes keychain passwords, messages and Safari cookies, often from personal phones that also hold work mail. No reader infection is confirmed. Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH

## Tune & triage
Safari may show only "18.7", so confirm the exact build in Intune. Update the phone, then revoke sessions.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: LOW.

## Microsoft Defender (KQL)

```kusto
// =====================================================================
// HUNT DROP #34 - DarkSword on news sites (builds on Intel Drop #93)
// Platform: Microsoft Defender XDR Advanced Hunting (KQL)
// STATUS: UNTESTED in a live tenant. Test and tune before use. Run each block on its own.
// These hunts show EXPOSURE and AFTERMATH. None of them proves an iPhone was compromised.
// =====================================================================

// ---------------------------------------------------------------------
// H1a - Accounts signing in from iPhones/iPads in the DarkSword iOS ranges
// ATT&CK: T1189 (analyst mapping)
// Hypothesis: staff read work mail on iPhones that still run the iOS builds the kit serves.
// Expected noise: High volume is possible. This is an exposure list, not an alert.
//   Safari may show only "18_7" (analyst note), so 18.7.3+ can appear: confirm in Intune.
//   Safari on iOS 26 reports a frozen 18.x token, so Safari 26+ is excluded below.
//   iPadOS Safari can present itself as a Mac and will be missed.
// Needs: Entra ID P2, EntraIdSignInEvents.
// ---------------------------------------------------------------------
EntraIdSignInEvents
| where Timestamp > ago(14d)
| where ErrorCode == 0
| where UserAgent has_any ("iPhone", "iPad")
| extend IosVer = replace_string(extract(@"OS (\d+(?:_\d+)+) like Mac OS X", 1, UserAgent), "_", ".")
| extend SafariMajor = coalesce(toint(extract(@"Version/(\d+)", 1, UserAgent)), 0)
| where isnotempty(IosVer) and SafariMajor < 26
| extend V = parse_version(IosVer)
| where V == parse_version("18.1.1")
    or V between (parse_version("18.4") .. parse_version("18.6.2"))
    or V between (parse_version("18.7") .. parse_version("18.7.2"))
| summarize LastSeen = max(Timestamp), SignIns = count(), Apps = make_set(Application, 10),
            Managed = max(IsManaged), Compliant = max(IsCompliant)
    by AccountUpn, AccountObjectId, IosVer
| order by Managed asc, SignIns desc

// ---------------------------------------------------------------------
// H1b - Enrolled iPhones/iPads in the DarkSword iOS ranges
// ATT&CK: T1189 (analyst mapping)
// Hypothesis: Defender-enrolled iPhones still run the iOS builds the kit serves.
// Expected noise: Low. Enrolled devices only, so personal phones are not here.
// Check: the OSPlatform value "iOS" is not listed on the schema page. Confirm it with
//   DeviceInfo | distinct OSPlatform
// ---------------------------------------------------------------------
DeviceInfo
| where Timestamp > ago(14d)
| where OSPlatform =~ "iOS"
| summarize arg_max(Timestamp, *) by DeviceId
| extend V = parse_version(OSVersion)
| where V == parse_version("18.1.1")
    or V between (parse_version("18.4") .. parse_version("18.6.2"))
    or V between (parse_version("18.7") .. parse_version("18.7.2"))
| project Timestamp, DeviceName, OSVersion, Model, LoggedOnUsers, OnboardingStatus

// ---------------------------------------------------------------------
// H2 - Contact with the exploit kit router or its domains (path + IOC sweep)
// ATT&CK: T1189, T1071.001 (analyst mapping)
// Hypothesis: devices on our network loaded a page carrying the injected iframe.
// Expected noise: Low. A Windows/macOS hit means the user opened an affected page;
//   the kit targets iPhones only. RemoteUrl is often only the host name for HTTPS.
// Gap: most iPhone traffic is not in DeviceNetworkEvents. Run the same domains and the
//   "/weifile/" path in proxy, DNS and guest Wi-Fi logs back to 13 Nov 2026.
// ---------------------------------------------------------------------
let KitDomains = dynamic(["2tk1o2d6xrebzjo.icu","4uda1n18wkfeta2.icu","xfuaxlw4-afs.icu",
    "ganh63mks3ys.icu","ebzgddobsbv.sbs","1hhun6r2-q.rest","h67329vrzrzsmc.top",
    "cfiunxbmdm.monster","hsnxjtw.click","auuabuub.top","lzios.shop","weifile.rest"]);
let KitIPs = dynamic(["93.152.209.21","85.239.144.252"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any (KitDomains)
    or RemoteUrl contains "/weifile/"
    or RemoteIP in (KitIPs)
| project Timestamp, DeviceName, InitiatingProcessAccountUpn, InitiatingProcessFileName,
          RemoteUrl, RemoteIP, RemotePort, ActionType
| order by Timestamp desc

// ---------------------------------------------------------------------
// H3 - iPhone session continued from somewhere else (possible cookie replay)
// ATT&CK: T1539, T1550.004, T1078.004 (analyst mapping)
// Hypothesis: a session opened on an iPhone is later used by a non-iOS client, or from a
//   new country, on an IP the phone never used.
// Note: sources list Safari cookies as stolen data. They do NOT report replay against M365.
// Expected noise: Medium. VPN, roaming, iCloud Private Relay, app user agents, iPad Safari
//   in desktop mode. Start with NewCountry == true and accounts from H1a.
// ---------------------------------------------------------------------
let Lookback = 14d;
let iOSAgents = dynamic(["iPhone","iPad","iOS","CFNetwork","Darwin"]);
let IosSessions = EntraIdSignInEvents
    | where Timestamp > ago(Lookback) and ErrorCode == 0 and isnotempty(SessionId)
    | where UserAgent has_any ("iPhone", "iPad")
    | summarize IosFirst = min(Timestamp), IosIPs = make_set(IPAddress, 50),
                IosCountries = make_set(Country, 10) by AccountObjectId, SessionId;
EntraIdSignInEvents
| where Timestamp > ago(Lookback) and ErrorCode == 0 and isnotempty(SessionId)
| where isnotempty(UserAgent) and not(UserAgent has_any (iOSAgents))
| join kind=inner IosSessions on AccountObjectId, SessionId
| where Timestamp > IosFirst and not(set_has_element(IosIPs, IPAddress))
| extend NewCountry = not(set_has_element(IosCountries, Country))
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Apps = make_set(Application, 10), IPs = make_set(IPAddress, 10),
            Countries = make_set(Country, 10), Agents = make_set(UserAgent, 5)
    by AccountUpn, AccountObjectId, SessionId, NewCountry
| order by NewCountry desc, FirstSeen desc
```

## CrowdStrike Falcon (CQL)

```
// =====================================================================
// HUNT DROP #34 - DarkSword on news sites (builds on Intel Drop #93)
// Platform: CrowdStrike Falcon Next-Gen SIEM / Advanced Event Search (CQL)
// STATUS: UNTESTED in a live tenant. Test and tune before use.
// Run each block as its own query. Set the time picker as stated in each block.
// =====================================================================

// ---------------------------------------------------------------------
// H2a - DNS lookups for exploit kit domains (IOC sweep)
// ATT&CK: T1189, T1071.001 (analyst mapping)
// Hypothesis: hosts on our network loaded a page carrying the injected iframe.
// Expected noise: Low. A desktop hit means the page was opened; the kit targets iPhones only.
// Time picker: last 30 days or longer (the source advises searching from 13 Nov 2026).
// ---------------------------------------------------------------------
#event_simpleName=DnsRequest
| DomainName=/(^|\.)(2tk1o2d6xrebzjo\.icu|4uda1n18wkfeta2\.icu|xfuaxlw4-afs\.icu|ganh63mks3ys\.icu|ebzgddobsbv\.sbs|1hhun6r2-q\.rest|h67329vrzrzsmc\.top|cfiunxbmdm\.monster|hsnxjtw\.click|auuabuub\.top|lzios\.shop|weifile\.rest)$/i
| groupBy([ComputerName, DomainName, ContextBaseFileName], function=[count(as=Lookups), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
| sort(LastSeen, order=desc)

// ---------------------------------------------------------------------
// H2b - Connections to the kit servers (IOC sweep)
// ATT&CK: T1189, T1071.001 (analyst mapping)
// Hypothesis: as H2a, for hosts that resolved the name elsewhere (proxy, DoH).
// Expected noise: Low.
// Time picker: last 30 days.
// ---------------------------------------------------------------------
#event_simpleName=NetworkConnectIP4
| in(RemoteAddressIP4, values=["93.152.209.21", "85.239.144.252"])
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort], function=[count(as=Connections), max(@timestamp, as=LastSeen)])
| sort(LastSeen, order=desc)

// ---------------------------------------------------------------------
// H1 - Accounts signing in from iPhones in the DarkSword iOS ranges
// ATT&CK: T1189 (analyst mapping)
// Hypothesis: staff read work mail on iPhones that still run the iOS builds the kit serves.
// Needs: the Microsoft Entra ID sign-in connector in Next-Gen SIEM.
// UNVERIFIED: that the raw sign-in event carries the user agent and the userPrincipalName key in
//   this form. The query reads @rawstring to avoid guessing parsed field names. Check one event first.
// Expected noise: exposure list, not an alert. Safari may show only 18_7 for 18.7.x builds.
// Time picker: last 14 days.
// ---------------------------------------------------------------------
#Vendor="microsoft" #event.module=/^(entraid|azure)$/
| @rawstring=/iPhone OS (?<IosVersion>18_1_1|18_[45](_\d+)?|18_6(_[0-2])?|18_7(_[0-2])?) like Mac/i
| @rawstring!=/Version\/(2[6-9]|[3-9]\d)\./
| @rawstring=/"userPrincipalName"\s*:\s*"(?<Upn>[^"]+)"/i
| groupBy([Upn, IosVersion], function=[count(as=SignIns), max(@timestamp, as=LastSeen)])
| sort(SignIns, order=desc)

// ---------------------------------------------------------------------
// H3 - iPhone session continued elsewhere (possible cookie replay): NO CQL PROVIDED
// The session ID and parsed sign-in field names for the Entra ID connector could not be verified
// in public documentation in this run, so no query is offered. Use the Defender KQL (H3).
// ---------------------------------------------------------------------
```

Queries are untested: tune before use.

## Sources

1. iVerify (11 Dec 2026): <https://www.iverify.com/blog/ios-exploit-kits-global-news-sites>
2. The Hacker News (23 Dec 2026): <https://thehackernews.com/2026/12/hackers-deploy-darksword-on-news-sites.html>
3. Kaspersky (21 Dec 2026): <https://kaspersky.com/about/press-releases/kaspersky-uncovers-iphone-attacks-using-coruna-and-darksword-to-steal-cryptocurrency-and-hijack-instagram-and-telegram-accounts>
4. Google Threat Intelligence Group (18 Mar 2026, background): <https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain>
5. Apple (12 Dec 2025, background): <https://support.apple.com/en-us/125885>
