---
title: "Intel Drop 60 | AI-assisted intrusion: web foothold to 3 peers in 13 minutes"
type: intel-drop
drop: 60
attack: [T1190, T1552.001, T1213, T1505.003, T1090.001]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "An ISP breach linked to an attacker-run CyberStrikeAI console: subscriber records queried about 7 minutes in, web shells on three peer servers by 13 minutes."
date: 2026-12-03
---

An ISP intrusion has been linked to an attacker-controlled CyberStrikeAI console. About 7 minutes after the first recovered command, subscriber records were queried. By about 13 minutes, PHP web shells sat on three peer servers, planted through an upload handler the operator found by probing. The pivot was simple: database credentials read from application config files. When outbound traffic failed, the operator built an internal relay within minutes. The same infrastructure later swapped the console for a modified ARTEX build.

Seven more intrusions showed the same high-tempo pattern against a government body, a retailer, a telecom and payments provider, a national rail operator, a business school, a university and a hosting provider. These are not assessed as one campaign, and full autonomy is not established: the evidence points to AI-assisted orchestration.

Companion hunt: [Hunt Drop 24](/hunting/hunt-drop-24-machine-speed-shells-hunting-ai-run-linu/).

## Attack chain, ISP case (ATT&CK, analyst-mapped)

1. Custom PHP web app exploited (T1190)
2. Credentials read from app config files (T1552.001)
3. Subscriber records queried at about 7 minutes (T1213)
4. PHP web shells on 3 peer servers by about 13 minutes (T1505.003)
5. Internal relay built after egress failed (T1090.001)

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| AI-assisted orchestration | MODERATE |
| Full autonomy | NOT ESTABLISHED |

The seven similar intrusions are not one campaign.

## Business risk

Exposed PHP, Java and Node.js apps with secrets in config files can turn into data loss and lateral spread faster than a human analyst can triage the first alert.

## What to do now

- Alert on PHP, Java or Node.js processes spawning shells or bursts of commands.
- Move database and service secrets out of app config files and rotate them.
- Restrict server egress and flag hosts that start relaying for peers.
- Contain web-shell alerts within minutes, not hours.

## Sources

1. Microsoft Security Blog (1 Dec 2026): <https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/>
2. The Hacker News (2 Dec 2026): <https://thehackernews.com/2026/12/microsoft-details-ai-assisted-isp.html>
