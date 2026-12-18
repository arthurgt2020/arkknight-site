---
title: "Hunt Drop 29 | SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC"
hypothesis: "If SoftSeal-style mail reached our users, we expect messages claiming a trusted brand domain that pass authentication yet arrive from Microsoft's shared outbound ranges, a path that brand rarely uses."
attack: [T1672, T1656, T1566, T1562]
dataSources: ["Email events", "Cloud app events", "Microsoft 365 audit logs"]
languages: [KQL, CQL]
drop: 29
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-16
---

Builds on [Intel Drop 78](/intel/intel-drop-78-softseal-forged-brand-mail/).

Threat Intelligence · Arkknight
https://arkknight.si

HUNT DROP 🧠 29 | SoftSeal: Hunting Brand Mail That Passes SPF, DMARC and ARC
Builds on Intel Drop 🧠 78

## The hypothesis
If SoftSeal-style mail reached our users, we expect messages claiming a trusted brand domain that pass authentication yet arrive from Microsoft's shared outbound ranges, a path that brand rarely uses.

## What to hunt
- Brand-domain mail with SPF and DMARC pass arriving via Microsoft 365 IP ranges, against a 30-day view (T1672, T1656)
- Delivered messages from those senders carrying links (T1566)
- Tenant drift: new or changed inbound connectors, Enhanced Filtering skip-lists, mail flow rules touching Received headers (T1562, analyst mapping)

## Business risk
Spoofed mail from a brand a GCC finance or government team trusts can drive credential theft or payment fraud. Microsoft contained the pattern in December, so this hunt is retrospective. Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH (analyst judgement, consistent with Intel Drop 🧠 78).

## Tune & triage
Allow-list brands that genuinely send via Microsoft 365. On a hit: pull full headers, compare Return-Path with the sending tenant, check who clicked, then block the sender pattern.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: MODERATE. Detection fidelity: LOW.

## Microsoft Defender (KQL)

```kusto
// HUNT DROP #29 - Defender XDR Advanced Hunting (KQL)
// Generated 2026-12-16. UNTESTED in a live tenant. Builds on Intel Drop #78 (SoftSeal).

// ===== H1a =====
// HUNT DROP #29 | H1a Brand mail passing auth via Microsoft shared ranges (domain summary)
// Builds on Intel Drop #78 (SoftSeal) | ATT&CK: T1672, T1656, T1566 (analyst mappings)
// Hypothesis: If SoftSeal-style mail reached us, brand domains that rarely send via Microsoft 365 show auth-pass mail from Microsoft ranges.
// Expected noise: Brands that legitimately use M365 or relay through it; bulk senders. Allow-list by domain; raise the share threshold.
// UNTESTED in a live tenant: test and tune before any production use.
// Window: 30d (Advanced Hunting retention), longer than the 14d default because the campaign ran Oct-early Dec 2026.
let EOP = dynamic(["40.92.0.0/15","40.107.0.0/16","52.100.0.0/14","104.47.0.0/17"]); // Microsoft 365 ID 9/10 IPv4 ranges (Learn page dated 10/31/2024; re-check)
let Brands = dynamic(["github.com","cisco.com","accenture.com","hilton.com","aa.com","ubs.com"]); // EDIT: brands/vendors your users trust (Guardio named these among 101)
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound"
| where SenderFromDomain in~ (Brands)
| extend ViaM365 = iff(isnotempty(SenderIPv4), ipv4_is_in_any_range(SenderIPv4, EOP), false)
| extend Auth = parse_json(AuthenticationDetails)   // key names (SPF, DMARC) to be confirmed in your tenant
| extend AuthPass = tostring(Auth.SPF) =~ "pass" and tostring(Auth.DMARC) =~ "pass"
| summarize Msgs = count(), ViaM365 = countif(ViaM365), ViaM365AuthPass = countif(ViaM365 and AuthPass),
            Recipients = dcount(RecipientEmailAddress), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            SampleSubject = take_any(Subject), SampleIP = take_any(SenderIPv4) by SenderFromDomain
| extend ShareViaM365 = round(todouble(ViaM365) / Msgs, 2)
| where ViaM365AuthPass > 0 and ShareViaM365 < 0.2
| order by ViaM365AuthPass desc

// ===== H1b =====
// HUNT DROP #29 | H1b Message-level drill-down for a flagged brand domain
// Builds on Intel Drop #78 (SoftSeal) | ATT&CK: T1672, T1656, T1566 (analyst mappings)
// Hypothesis: Messages from a flagged domain via Microsoft ranges with Return-Path matching From are SoftSeal-pattern candidates (Guardio markers, not confirmed by Microsoft).
// Expected noise: Legitimate M365-hosted senders; marketing platforms on Microsoft infrastructure.
// UNTESTED in a live tenant: test and tune before any production use.
let EOP = dynamic(["40.92.0.0/15","40.107.0.0/16","52.100.0.0/14","104.47.0.0/17"]); // Microsoft 365 ID 9/10 IPv4 ranges (Learn page dated 10/31/2024; re-check)
let Dom = "example-brand.com"; // EDIT: SenderFromDomain flagged by H1a
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound" and SenderFromDomain =~ Dom
| where iff(isnotempty(SenderIPv4), ipv4_is_in_any_range(SenderIPv4, EOP), false)
| extend ReturnPathMatchesFrom = SenderMailFromDomain =~ SenderFromDomain
| project Timestamp, NetworkMessageId, SenderFromAddress, SenderMailFromAddress, ReturnPathMatchesFrom, SenderIPv4,
          RecipientEmailAddress, Subject, AuthenticationDetails, Connectors, DeliveryAction, DeliveryLocation,
          ThreatTypes, DetectionMethods, UrlCount, AttachmentCount
| order by Timestamp desc

// ===== H2 =====
// HUNT DROP #29 | H2 Mail-flow drift: inbound connectors, Enhanced Filtering skip-list, header-stripping rules
// Builds on Intel Drop #78 (SoftSeal) | ATT&CK: T1562 (analyst mapping, loose)
// Hypothesis: SoftSeal chained OnPremises inbound connector + EFSkipLastIP + header-stripping mail flow rule in the attacker's own tenant; the same changes in our tenant are unexpected drift or admin misuse.
// Expected noise: Planned hybrid / gateway onboarding. Allow-list known change windows and admin accounts.
// UNTESTED in a live tenant: test and tune before any production use.
// Window: 14d. Requires Defender for Cloud Apps with the Microsoft 365 activities connector enabled so Exchange admin events reach CloudAppEvents.
// Application value and Exchange cmdlet ActionType names to be confirmed in your tenant; RemoveHeader parameter name is analyst knowledge (not opened this run).
CloudAppEvents
| where Timestamp > ago(14d)
| where Application has "Exchange"
| where ActionType in~ ("New-InboundConnector", "Set-InboundConnector", "New-TransportRule", "Set-TransportRule")
| extend Raw = tostring(RawEventData)
| where (ActionType has "InboundConnector" and Raw has_any ("EFSkipLastIP", "EFSkipIPs", "OnPremises"))
     or (ActionType has "TransportRule" and Raw has_any ("RemoveHeader", "Received"))
| project Timestamp, ActionType, Application, AccountDisplayName, AccountId, IsAdminOperation, IPAddress, CountryCode, UserAgent, ObjectName, Raw
| order by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
// HUNT DROP #29 - CrowdStrike Falcon Next-Gen SIEM (CQL)
// Generated 2026-12-16. UNTESTED. Builds on Intel Drop #78 (SoftSeal).
// Falcon has no native email telemetry: H1 (mail-path hunt) has no verified CQL equivalent and is Defender-only.

// ===== C1 =====
// HUNT DROP #29 | C1 Inbound connector created/changed with OnPremises type or Enhanced Filtering skip-list
// Builds on Intel Drop #78 | ATT&CK: T1562 (analyst mapping, loose)
// Hypothesis: Unplanned New/Set-InboundConnector with OnPremises, EFSkipLastIP or EFSkipIPs in our tenant.
// Expected noise: Planned hybrid or gateway onboarding.
// UNTESTED. Set the Falcon time picker to the last 14 days. Requires Microsoft 365 audit logs ingested into Falcon Next-Gen SIEM.
// Field names after the regex filters (#Vendor, event.action, user.name, source.ip) are UNVERIFIED: the regex filters search the raw event so they work regardless.
/New-InboundConnector|Set-InboundConnector/i
| /EFSkipLastIP|EFSkipIPs|OnPremises/i
| table([@timestamp, #Vendor, event.action, user.name, source.ip, @rawstring], limit=200)

// ===== C2 =====
// HUNT DROP #29 | C2 Transport rule created/changed that touches Received headers
// Builds on Intel Drop #78 | ATT&CK: T1562 (analyst mapping, loose)
// Hypothesis: New/Set-TransportRule that removes or rewrites Received headers (SoftSeal stripped Received headers per The CyberSec Guru).
// Expected noise: Legitimate header-hygiene rules by messaging admins.
// UNTESTED. Set the Falcon time picker to the last 14 days. Requires Microsoft 365 audit logs ingested into Falcon Next-Gen SIEM.
// Field names after the regex filters (#Vendor, event.action, user.name, source.ip) are UNVERIFIED: the regex filters search the raw event so they work regardless.
/New-TransportRule|Set-TransportRule/i
| /RemoveHeader|Received/i
| table([@timestamp, #Vendor, event.action, user.name, source.ip, @rawstring], limit=200)

// ===== C3 =====
// HUNT DROP #29 | C3 Who is changing mail flow (summary)
// Builds on Intel Drop #78 | ATT&CK: T1562 (analyst mapping, loose)
// Hypothesis: A rarely seen or new admin account changing connectors and transport rules.
// Expected noise: Messaging admins; scheduled automation.
// UNTESTED. Set the Falcon time picker to the last 14 days. Requires Microsoft 365 audit logs ingested into Falcon Next-Gen SIEM.
// Field names after the regex filters (#Vendor, event.action, user.name, source.ip) are UNVERIFIED: the regex filters search the raw event so they work regardless.
/New-InboundConnector|Set-InboundConnector|New-TransportRule|Set-TransportRule/i
| groupBy([user.name], function=[count(as=changes), min(@timestamp, as=first), max(@timestamp, as=last)])
| sort(changes, order=desc)
```

Queries are untested: tune before use.

## Sources

1. Dark Reading (2026-12-15): <https://www.darkreading.com/perimeter/softseal-flaw-hackers-spoof-100-brands-microsoft-365>
2. The CyberSec Guru (2026-12-14): <https://thecybersecguru.com/news/softseal-microsoft-365-email-spoofing-spf-dmarc-arc/>
3. SMTPedia (2026-12-10 (advisory), updated 12-15): <https://smtpedia.com/microsoft-adv260002-exchange-online-inbound-connector-spoofing-spf-dmarc/>
