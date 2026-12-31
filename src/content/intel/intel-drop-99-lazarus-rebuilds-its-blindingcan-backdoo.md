---
title: "Intel Drop 99 | Lazarus rebuilds its BLINDINGCAN backdoor"
type: intel-drop
drop: 99
actor: Lazarus Group
attack: [T1543.003, T1071.001, T1574.001, T1555.003]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "A rewritten BLINDINGCAN ran on a machine in Japan in November 2026, using signed Microsoft programs in user folders to load malicious DLLs."
date: 2026-12-27
---

Researchers have documented a rewritten BLINDINGCAN, a backdoor long tied to North Korea's Lazarus Group. The main intrusion ran on one machine in Japan from 9 to about 23 November. Related loaders turned up on a second machine in Japan in mid-December and on one in the Philippines in September.

The operators copied signed Microsoft programs into user folders named OpenAI, DnsCache and LINE, then placed malicious DLLs beside them. They also used a keylogger, plus tools that recover the keys protecting saved Chrome and Edge passwords.

We don't know how they first got in. The backdoor is assessed as a new generation of BLINDINGCAN because its commands and output match a build from October 2025.

Companion hunt: [Hunt Drop 37](/hunting/hunt-drop-37-lazarus-blindingcan-signed-binaries-in-a/).

## Attack chain

1. Stager runs as a Windows service inside svchost.exe. First way in is unknown (T1543.003)
2. New backdoor loads in memory, with encrypted HTTPS traffic to two C2 domains (T1071.001)
3. Signed Microsoft programs load bad DLLs from user folders named OpenAI, DnsCache and LINE (T1574.001)
4. Browser keys and keystrokes targeted: tools go after Chrome and Edge password keys (T1555.003)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | MODERATE |
| Lazarus link | MODERATE |

## Business risk

Cleaning the laptop isn't enough. If browser passwords and cookies were stolen, an intruder could still reach your email, cloud and finance systems afterwards.

## What to do now

- Hunt for AppVShNotify.exe or wkspbroker.exe running from AppData\Local.
- Review new services in the netsvcs group and changes to the LSA Security Packages value.
- Search DNS and proxy logs for both published C2 domains.
- Reset passwords and end active sessions for anyone who's been exposed.

## Sources

1. Gen Digital (23 Dec 2026): <https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain>
2. The Hacker News (25 Dec 2026): <https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html>
