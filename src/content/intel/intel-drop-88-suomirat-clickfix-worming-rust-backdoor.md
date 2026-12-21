---
title: "Intel Drop 88 | SUOMIRAT: ClickFix lures deliver a worming Rust backdoor"
type: intel-drop
drop: 88
attack: [T1204.004, T1197, T1218, T1021.002]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "A Rust backdoor spread from compromised WordPress sites via KongTuke ClickFix lures side-loads through a signed binary and carries an operator-triggered SMB worm module."
date: 2026-12-20
---

A newly documented Rust backdoor, SUOMIRAT, is spreading through ClickFix lures on compromised WordPress sites served via the KongTuke traffic distribution system. The pasted command fetches a batch script, drops a renamed signed Embarcadero binary and the payload into the user's Themes folder, strips Mark-of-the-Web and side-loads a loader that maps the Rust agent in memory.

The backdoor uses encrypted HTTPS C2 with a domain generation algorithm and can run PowerShell, move files and take screenshots. An operator-triggered worm module spreads over SMB shares and injects launch lines into scripts, although it was not seen in telemetry. Beacons came from 170 IPs in 10 countries across education, government and telecom. Researchers assess one operator runs both delivery and backdoor.

Companion hunt: [Hunt Drop 31](/hunting/hunt-drop-31-hunting-suomirat-clickfix-to-rust-backdo/).

## Infection chain

1. Compromised WordPress: KongTuke serves a ClickFix lure (T1204.004)
2. curl or bitsadmin fetch: batch script, signed binary and payload (T1197)
3. Signed-binary side-load: vclreg.exe in the user Themes folder (T1218)
4. SMB worm module: share staging and script injection (T1021.002)

The worm is operator-triggered and was not seen in telemetry.

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Malware analysis | HIGH |
| Single-operator link | MODERATE |

## Business risk

A single paste can become a foothold that spreads across file shares and scripts. Broad share access turns one infection into many.

## What to do now

- Restrict the Windows Run dialog and alert on Run-box commands using curl or bitsadmin.
- Hunt for vclreg.exe and .dat or .bpl files under the user Themes folder.
- Check HKCU Run and Startup for "ThemeCache" entries.
- Monitor scripts on writable shares for unexpected changes.

## Sources

1. Elastic Security Labs (18 Dec 2026): <https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke>
2. The Hacker News (18 Dec 2026): <https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html>
3. SC Media (18 Dec 2026): <https://www.scworld.com/brief/new-suomirat-backdoor-spreads-via-clickfix-social-engineering-campaigns>
