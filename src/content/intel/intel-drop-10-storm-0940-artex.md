---
title: "Intel Drop 10 | ConnectWise cloud app abuse pinned on China-aligned Storm-0940"
type: intel-drop
drop: 10
actor: Storm-0940
attack: [T1110.003, T1195, T1078.004, T1087.004, T1098.001, T1098.003]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "Follow-up to Intel Drop 02: Microsoft assesses that China-state aligned Storm-0940 used the agentic AI framework ARTEX to abuse ConnectWise cloud app credentials. Sign-in attempts reached 2,250+ Microsoft 365 tenants."
date: 2026-10-22
---

Follow-up to [Intel Drop 02](/intel/intel-drop-02-connectwise-skykick/). Microsoft assesses that China-state aligned Storm-0940 used ARTEX, an agentic AI pentest framework, to abuse ConnectWise cloud app credentials. Sign-in attempts reached 2,250+ Microsoft 365 tenants. In some environments, the actor added app credentials and changed privileged roles.

Companion hunt: [Hunt Drop 3](/hunting/hunt-drop-03-storm-0940-app-abuse/).

## Attack chain (ATT&CK)

1. Password spray: 327 accounts, 8 organisations (T1110.003)
2. ConnectWise cloud app credentials taken (T1195)
3. Sign-in attempts against 2,250+ tenants (T1078.004)
4. Graph recon and new app credentials (T1087.004, T1098.001)
5. Privileged role changes, self-assigned Global Administrator (T1098.003)

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4), for tenants with the apps.

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Storm-0940 attribution | MODERATE |

## What to do now

- Find the ConnectWise/SkyKick apps by app ID. Review service principal sign-ins, credential additions and role changes since 1 October.

## Sources

1. Microsoft Threat Intelligence (21 Oct 2026): <https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/>
2. CyberScoop (21 Oct 2026): <https://cyberscoop.com/microsoft-attributes-connectwise-supply-chain-attack-china-storm-0940/>
