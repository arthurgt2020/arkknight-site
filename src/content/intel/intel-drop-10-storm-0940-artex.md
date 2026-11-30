---
title: "Intel Drop 10 | Microsoft attributes ConnectWise app abuse to Storm-0940 (ARTEX framework)"
type: intel-drop
drop: 10
actor: Storm-0940
attack: [T1199, T1195, T1110.003, T1078.004, T1528, T1087.004, T1098.001, T1098.003, T1580, T1555.006]
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "Follow-up to Intel Drop 02: Microsoft attributes the ConnectWise app abuse to Storm-0940 and the ARTEX agentic AI framework. 2,250+ tenants were targeted."
date: 2026-10-22
---

Follow-up to [Intel Drop 02](/intel/intel-drop-02-connectwise-skykick/). Microsoft attributes the ConnectWise multi-tenant app abuse to the nation-state actor Storm-0940, which used the ARTEX agentic AI framework to run the campaign at scale. More than 2,250 tenants were targeted, and some reached privileged access in under three hours. ConnectWise's CEO confirmed the incident, and Huntress corroborated it.

Companion hunt: [Hunt Drop 3](/hunting/hunt-drop-03-storm-0940-app-abuse/).

## Attack chain (ATT&CK per Microsoft; T1110.003 analyst-mapped)

1. Password spray: 151,000+ failures against 327 accounts, 10–14 Oct (T1110.003)
2. Downstream tenants reached through a trusted multi-tenant ConnectWise app (T1199, T1195)
3. App-only sign-ins with stolen app credentials (T1078.004, T1528)
4. Privileged accounts and cloud infrastructure mapped (T1087.004, T1580)
5. App credentials and privileged roles added; one app self-assigned Global Administrator (T1098.001, T1098.003)
6. Bulk Key Vault secret reads (T1555.006)

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5), for a tenant with an affected app consented and the connection not disabled. Analyst score from Hunt Drop 3.

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Attribution to Storm-0940 | Microsoft's assessment |

## Business risk

The attack path is the vendor app itself. App-only Graph access reaches mail, SharePoint and Key Vault secrets, and role changes give full tenant control.

## What to do now

- Disable affected ConnectWise app connections, as ConnectWise advised
- Review app credential and role changes on every high-privilege multi-tenant app

## Sources

1. Microsoft Threat Intelligence (21 Oct 2026): <https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/>
2. Cybersecurity Dive (22 Oct 2026): <https://www.cybersecuritydive.com/news/china-nexus-actor-attack-connectwise-cloud-backup/833727/>
