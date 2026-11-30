---
title: "Intel Drop 53 | Cacti zero-day: four requests to a shell"
type: intel-drop
drop: 53
attack: [T1190, T1059.004]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "A researcher published a four-request exploit for Cacti 1.2.31, unannounced and unpatched. It needs the guest account enabled, and honeypots logged probes within a day."
date: 2026-11-29
---

A researcher published a four-request exploit ("4HTTP2SHELL") for Cacti 1.2.31, unannounced and unpatched: no CVE and no vendor fix yet. It needs the guest account enabled. Honeypots logged SQL injection probes within a day, and one research team now reports exploitation in the wild.

Companion hunt: [Hunt Drop 22](/hunting/hunt-drop-22-cacti-4http2shell-hunting-web-workers-tu/).

## Exploit chain (ATT&CK, analyst-mapped)

1. Guest request stores SQL in a graph display setting (T1190)
2. Stored value runs in a DB query and rewrites a poller item
3. Poller runs the command as the Cacti account (T1059.004)
4. Exposed: stored device credentials and DB config

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Lab exploit works | HIGH |
| In-the-wild exploitation | MODERATE |
| Attribution | None public |

## Business risk

Cacti holds network device credentials, so a foothold gives attackers a quiet path into core infrastructure.

## What to do now

- Disable the Cacti guest account and keep its web UI off the internet
- Audit Cacti poller items for changes nobody made

## Sources

1. BleepingComputer (27 Nov 2026): <https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/>
2. watchTowr (26 Nov 2026, updated 28 Nov): <https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/>
3. Previdian (26 Nov 2026, updated 27 Nov): <https://blog.previdian.com/cacti-zero-day-what-we-know-so-far/>
