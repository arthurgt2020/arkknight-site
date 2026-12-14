---
title: "Intel Drop 70 | TeamViewer CVSS 10 chain: patch remote access now"
type: intel-drop
drop: 70
attack: []
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "CVE-2026-125690 allows network code execution on TeamViewer Remote, Tensor and ONE. No exploitation known; the desktop fix is 15.84.7."
date: 2026-12-08
---

TeamViewer has fixed CVE-2026-125690, a CVSS 10.0 vulnerability chain that could let an attacker execute code over a network on devices running TeamViewer Remote, Tensor or ONE. It was reported through the bug bounty programme on 4 December and disclosed on 7 December. There is no indication of exploitation and technical details are withheld until users update. Remote-access software is a high-value target, so we assess that patch analysis by attackers is likely. DEX, Frontline and Engage are not affected.

As a stopgap, TeamViewer now limits unpatched devices to partners they have connected to before, and says this does not replace updating. For MSSPs and MSPs in the region, TeamViewer often sits on admin workstations, servers and jump hosts, sometimes outside central patching.

## Defender actions

1. Affected: TeamViewer Remote, Tensor and ONE
2. Impact: code execution on devices over a network
3. Update: desktop 15.84.7; legacy 15.64, 14.7 and 13.2 have fixed builds
4. Can't update yet? Stop TeamViewer apps and services

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Vulnerability (vendor bulletin) | HIGH |
| Exploitation | NONE KNOWN |

## Business risk

Code execution in a trusted remote-access tool hands an attacker a privileged foothold and a path into every network that tool supports.

## What to do now

- Update desktop installs to 15.84.7, and legacy 15.64, 14.7 and 13.2 installs to their fixed builds.
- Update mobile apps and SDK builds.
- If you can't update yet, stop TeamViewer apps and services.
- Inventory unmanaged installs and enable automatic updates.

## Sources

1. TeamViewer bulletin TV-2026-1017 (7 Dec 2026): <https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/>
2. The Hacker News (7 Dec 2026): <https://thehackernews.com/2026/12/teamviewer-warns-of-critical-cvss-100.html>
