---
title: "Intel Drop 101 | HaloPSA zero-day hits self-hosted servers"
type: intel-drop
drop: 101
attack: [T1190, T1098, T1059.001, T1134]
risk: { likelihood: 4, impact: 5 }
tlp: CLEAR
summary: "CVE-2026-160777 in HaloPSA needs no login. A public exploit appeared on 27 December and attacks on self-hosted servers followed the next day."
date: 2026-12-29
---

HaloPSA is where many service providers log tickets and manage the organisations they support. On 27 December a researcher published a working exploit for it, and attacks on self-hosted servers were seen by 08:47 UTC the next day.

CVE-2026-160777 (CVSS 9.8) needs no login. A crafted ticket request is treated as a trusted import, which can let an attacker create an admin API application or reset an admin password. The public chain then tries for SYSTEM on the Windows server.

What's been seen so far is smaller than the headline. One monitored organisation took 223 exploit requests from three IP addresses, and there's no evidence that code ran. The vendor has confirmed exploitation of unpatched self-hosted servers. It reports no evidence of compromise in its hosted service, which was patched by 06:25 UTC on 28 December.

Companion hunt: [Hunt Drop 38](/hunting/hunt-drop-38-halo2shell-when-a-ticket-becomes-system/).

## Attack chain

1. Crafted ticket request treated as a trusted import, so the login check is skipped (T1190)
2. Admin access created: a new admin API application, or an admin password reset (T1098)
3. Code runs through the image renderer: w3wp.exe → wkhtmltoimage.exe → cmd.exe → PowerShell (T1059.001)
4. Attempt to reach SYSTEM, then a reverse shell. Not seen completed in attacks so far (T1134)

## Risk

**20/25 CRITICAL** (likelihood 4 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation | HIGH |
| Actor | NOT IDENTIFIED |

## Business risk

A HaloPSA server can hold data on the organisations a provider supports, plus credentials for Microsoft 365 and remote management tools. If your provider loses that server, you may be exposed too.

## What to do now

- Take unpatched self-hosted servers offline, including test systems.
- Copy the IIS logs before you upgrade to 2.250.115 (stable) or 2.264.9 (beta).
- Look for API applications nobody created and admin password resets nobody asked for.
- Don't run Halo yourself? Ask your MSP if they do, and when they patched.

## Sources

1. Huntress (27–28 Dec 2026): <https://www.huntress.com/blog/halo2shell-halopsa>
2. BleepingComputer (28 Dec 2026): <https://bleepingcomputer.com/news/security/halopsa-urges-self-hosted-users-to-go-offline-amid-zero-day-attacks>
3. Previdian (27–28 Dec 2026): <https://blog.previdian.com/halo2shell-halopsa/>
4. notCVE, CVE-2026-160777 record (28 Dec 2026): <https://notcve.org/cve/CVE-2026-160777>
