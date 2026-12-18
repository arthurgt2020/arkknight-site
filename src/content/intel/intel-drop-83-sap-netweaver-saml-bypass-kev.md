---
title: "Intel Drop 83 | SAP NetWeaver SAML bypass exploited and added to CISA KEV"
type: intel-drop
drop: 83
attack: [T1595, T1606.002, T1078]
risk: { likelihood: 4, impact: 5 }
tlp: CLEAR
summary: "CVE-2026-120017 (CVSS 10.0): forged, unsigned SAML responses log on as any ABAP user, including DDIC and SAP*. Exploited about a month after the November patch; in CISA KEV since 16 Dec."
date: 2026-12-17
---

CVE-2026-120017 (CVSS 10.0) is now being exploited. When SAP NetWeaver AS ABAP acts as a SAML 2.0 service provider, it accepted assertions without checking their signature. An attacker who can reach the SAML endpoint and knows a username can forge a response and log on as that user, including DDIC and SAP*.

Exploitation was detected in the second week of December, about a month after SAP's November patch, using automated, purpose-built tooling. The observed sequence: pull /sap/saml2/sp/metadata, request the Fiori launchpad, then send rapid unsigned SAML POSTs to the ACS endpoint. CISA added the flaw to its Known Exploited Vulnerabilities catalog on 16 Dec. There is no workaround; SAP Note 3849308 is the fix.

Companion hunt: [Hunt Drop 30](/hunting/hunt-drop-30-sap-saml-bypass-hunting-forged-ddic-sap/).

## Attack chain

1. Fingerprint the target: GET /sap/saml2/sp/metadata (T1595)
2. Probe the launchpad: GET /sap/bc/ui2/flp
3. Forge SAML responses: unsigned POSTs to the ACS endpoint (T1606.002)
4. Log on as any user: DDIC, SAP* and named accounts (T1078)

## Risk

**20/25 CRITICAL** (likelihood 4 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation | HIGH |
| Attribution | NO ACTOR NAMED |

## Business risk

SAP runs finance, procurement and HR. Logon as a privileged user means payment fraud, data theft or sabotage of core business processes.

## What to do now

- Apply SAP Note 3849308 now; prioritise systems with SAML 2.0 logon enabled.
- Restrict internet access to /sap/saml2/ endpoints where possible.
- Review logons by DDIC, SAP* and other privileged users, new users and role changes since November.

## Sources

1. The Hacker News (16 Dec 2026): <https://thehackernews.com/2026/12/hackers-exploit-cvss-100-sap-netweaver.html>
2. SecurityOnline, CISA KEV (16 Dec 2026): <https://securityonline.info/cisa-kev-catalog-22-exploited-flaws-cisco-sap-fortiweb/>
3. RedRays, SAP Note 3849308 (10 Nov 2026): <https://redrays.io/blog/sap-note-3849308-saml2-authentication-bypass-cve-2026-120017/>
