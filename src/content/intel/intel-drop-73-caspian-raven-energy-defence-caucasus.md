---
title: "Intel Drop 73 | Caspian Raven targets energy and defence across the Caucasus"
type: intel-drop
drop: 73
actor: Caspian Raven
attack: [T1110.003, T1566.001, T1137, T1572, T1114.002, T1550.002]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "A likely state-aligned, Russian-speaking actor hit 36 energy, defence and government targets across Central Asia and the Caucasus via OWA password spraying, FortiGate gateways and macro documents."
date: 2026-12-10
---

A newly named espionage actor, Caspian Raven, has hit 36 targets in government, energy, defence and aviation since April 2026. Kazakhstan and Uzbekistan are the main focus, with targets also in Armenia, Azerbaijan, Georgia and Türkiye. Researchers assess it is likely state-aligned (moderate confidence) and Russian-speaking. Its phishing documents overlap with TAG-110, a cluster other analysts link to APT28, but that link rests on technique overlap only.

Access comes through OWA password spraying, FortiGate VPN gateways and macro documents that persist as Word startup templates. The operators then tunnel out with Plink reverse SSH and cloudflared, scan internal SMB, and pull mailboxes over EWS using pass-the-hash. Exfiltration was confirmed in two Kazakh cases.

## Attack chain (ATT&CK, analyst-mapped)

1. Initial access: OWA password spraying, FortiGate VPN, macro documents (T1110.003, T1566.001)
2. Persistence: the macro saves itself as a Word startup template (T1137)
3. Tunnelling: reverse SSH via Plink; cloudflared as a service (T1572)
4. Mailbox theft: EWS mailbox downloader using pass-the-hash (T1114.002, T1550.002)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4), scored for GCC energy and government organisations, which are not a confirmed target.

## Confidence

| Assessment | Confidence |
|---|---|
| State-aligned | MODERATE |
| APT28 link (overlap only) | LOW |

## Business risk

Energy and defence email is high-value intelligence. Weak OWA and VPN hygiene gives this actor quiet, long-term access to it, and compromised accounts are then used for follow-on phishing.

## What to do now

- Enforce MFA and password-spray detection on OWA and VPN; patch and audit FortiGate appliances.
- Alert on winword.exe spawning cmd.exe, on plink.exe, and on cloudflared service installs.
- Watch for bulk EWS mailbox access and internal SMB scanning.
- Block macros in internet-sourced Office files and keep Office current.

## Sources

1. Check Point Research (9 Dec 2026): <https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/>
2. The Hacker News (9 Dec 2026): <https://thehackernews.com/2026/12/russia-linked-caspian-raven-hackers.html>
