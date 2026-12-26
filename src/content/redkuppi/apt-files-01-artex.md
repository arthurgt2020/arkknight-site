---
episode: 1
series: APT Files
seriesNo: 1
title: How AI Agents Hack a Company
summary: "One typed goal. A swarm of AI agents. ARTEX was built to test security; now real attackers use it, and in some intrusions privileged access took under three hours."
publishDate: 2026-12-26
youtube: https://www.youtube.com/shorts/63UW_IWchkc
instagram: https://www.instagram.com/reel/DhavM02gTLu/
tiktok: https://www.tiktok.com/@redkuppi/video/7723644117112130837
tags: [ARTEX, AgenticAI, AISecurity, ThreatHunting]
---

## What happened

ARTEX is an open-source AI framework built for penetration testing. Attackers now use it in real intrusions. They set one objective, and a swarm of AI agents does the rest. In some intrusions, privileged access took under three hours.

## The attack chain

**Phase 1: Getting in**

1. **Objective:** a planner assigns tasks to AI agents
2. **Reconnaissance:** fast scans of apps and cloud (T1595)
3. **Initial access:** web flaws and password spraying (T1190, T1110.003)
4. **Persistence:** web shells and new app keys (T1505.003, T1098.001)

**Phase 2: Taking over**

1. **Credential access:** Kerberoasting and DCSync (T1558.003, T1003.006)
2. **Expansion:** directory and cloud mapped (T1087.002)
3. **Collection:** mailboxes and cloud storage (T1114.002, T1530)
4. **Impact:** espionage, extortion or fraud

## Our take

The techniques are familiar. The speed is not. A weakness you planned to fix next month can now be found and used in hours.

## What to detect

- Sudden bursts of failed sign-ins
- New web shells on exposed servers
- New keys added to cloud applications
- Kerberoasting and DCSync alerts

## How to respond

1. Review every internet-facing application
2. Enforce MFA and ban weak passwords
3. Remove secrets from code, and rotate any that were exposed
4. Limit what each cloud application can do

> ARTEX is a tool, not a threat actor. Seeing it does not tell you who is behind an attack.

Full analysis: [ARTEX research](/research/artex-agentic-ai-framework/) · [Hunt Drop #14](/hunting/hunt-drop-14-artex-ai-run-intrusion/)
