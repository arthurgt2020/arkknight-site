---
title: "Intel Drop 87 | Fake think-tank and news portals target Iran policy experts"
type: intel-drop
drop: 87
attack: [T1566.002, T1204.004, T1543.001, T1546.015]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "A campaign assessed with moderate confidence as Iran-nexus uses lookalike Atlantic Council and CBS News pages and paste-and-run lures to plant Mac and Windows backdoors."
date: 2026-12-20
---

A campaign assessed with moderate confidence as having an Iranian state nexus is targeting think-tank fellows, former officials, academics and outside experts. Lookalike Atlantic Council and CBS News pages, presented as guest-registration and meeting forms, show a fake "verify you are human" check that copies a command for the victim to paste.

On macOS the command installs DotNetAgent, a .NET NativeAOT backdoor that persists as a LaunchAgent. On Windows a PowerShell stager drops a C++ backdoor in ProgramData, adds a per-user COM hijack and a "Check System Updates" scheduled task. Domain registration began in February and tracked the regional conflict calendar. The impersonated organisations have no connection to the campaign.

## Infection chain

1. Lookalike portal: fake think-tank and news guest forms (T1566.002)
2. Fake human check: command pasted into Terminal or Run (T1204.004)
3. macOS: DotNetAgent with LaunchAgent persistence, polls C2 (T1543.001)
4. Windows: C++ backdoor with COM hijack and a "Check System Updates" task (T1546.015)

The impersonated organisations are not involved.

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Campaign cluster | HIGH |
| Iranian state nexus | MODERATE |

## Business risk

Advisers, analysts and former officials who comment on regional security are attractive espionage targets. Paste-and-run lures bypass attachment scanning and work on Macs.

## What to do now

- Brief policy, communications and leadership staff: no legitimate page asks you to paste commands.
- Alert on new LaunchAgents and binaries running from user-writable paths.
- Hunt for new HKCU CLSID entries pointing to ProgramData and the "Check System Updates" task.
- Block the published lure and C2 domains at DNS and proxy.

## Sources

1. Iru (17 Dec 2026): <https://www.iru.com/blog/randapp-iranian-espionage-campaign>
2. The Hacker News (18 Dec 2026): <https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html>
3. CyberScoop (17 Dec 2026): <https://cyberscoop.com/iranian-hackers-fake-cbs-news-atlantic-council-randapp-dotnetagent/>
