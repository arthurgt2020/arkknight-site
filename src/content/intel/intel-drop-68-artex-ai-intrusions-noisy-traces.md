---
title: "Intel Drop 68 | ARTEX AI intrusions leave noisy, hunt-ready traces"
type: intel-drop
drop: 68
attack: [T1059.003, T1059.001, T1552.005]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "At least four intrusions since 15 Nov tied to the ARTEX agentic framework: SQL Server spawning SYSTEM shells, 270+ commands in under an hour, encoded PowerShell and a payment skimmer."
date: 2026-12-08
---

New incident reporting shows what AI-run intrusions look like on real hosts. Responders tied at least four intrusions since 15 November to the ARTEX agentic framework. In one, SQL Server (sqlservr.exe) spawned cmd.exe as SYSTEM for reconnaissance and credential searches, followed by encoded PowerShell. In another, more than 270 commands ran in under an hour, 82 of them in a single ten-minute window. A Tomcat intrusion pulled payloads, requested AWS instance-role credentials and planted a payment skimmer on checkout pages, with log tampering.

The tell is the machine rhythm: repetitive echo tests ("OKQUOTED"), "===" delimiters, "zz"-prefixed files and SQL Agent jobs, and artx_* files in Temp and Public folders. It follows the FBI's 5 December warning that automated AI frameworks are hitting government and critical infrastructure. This is a follow-up to the ARTEX series (Intel Drops 10, 31, 38, 40 and 42).

Companion hunt: [Hunt Drop 26](/hunting/hunt-drop-26-ai-agent-on-the-sql-box-hunting-artex-se/).

## What responders saw (ATT&CK, analyst-mapped)

1. SQL Server shell: sqlservr.exe spawns cmd.exe as SYSTEM (T1059.003)
2. Machine-speed bursts: 270+ commands in under an hour, 82 in 10 minutes
3. Encoded PowerShell: -EncodedCommand, OKQUOTED echoes, zz* jobs (T1059.001)
4. Tomcat to cloud: /tmp/zz*.jsp and an AWS role credential request (T1552.005)

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity (incident response cases) | HIGH |
| ARTEX link (assessed) | MODERATE |

## Business risk

Exposed databases and app servers can be worked over in minutes, leading to credential theft, cloud access and card-payment fraud.

## What to do now

- Alert on database and web services spawning shells.
- Flag command bursts and encoded PowerShell from service accounts.
- Enforce IMDSv2 and audit instance-role use.
- Remove public exposure of SQL Server and admin consoles.

## Sources

1. Huntress (7 Dec 2026): <https://www.huntress.com/blog/detecting-artex-intrusions>
2. The Hacker News, FBI PSA background (5 Dec 2026): <https://thehackernews.com/2026/12/fbi-warns-hackers-are-using-autonomous.html>
