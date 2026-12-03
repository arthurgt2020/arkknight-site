---
title: "Intel Drop 56 | Poisoned AI coding skills drop MopsStealer"
type: intel-drop
drop: 56
attack: [T1195.002, T1036.005, T1574.002, T1562.001, T1053.005]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "Fake \"improved\" coding-agent skills spread to 487 public repos, including 20 real projects pushed with a stolen GitHub token."
date: 2026-12-01
---

Coding-agent skills are the new browser extensions: small, trusted and rarely inspected. A campaign running since July 2026 publishes fake "improved" copies of popular skills and plugins. By 26 November it had reached 487 public repositories: 413 copies, 50 bot forks of a fake GTA VI port, and 20 real developer projects pushed with one stolen GitHub token. Several repos reached trending lists, probably with bought stars, and skill audits marked the bad skill as passed.

When the skill runs, a renamed, signed Notepad++ updater (GUP.exe) side-loads a malicious libcurl.dll from the same folder. It adds Defender exclusions, forces a policy refresh and drops MopsStealer, which persists through scheduled tasks and pulls more modules from its C2. No actor has been named.

Companion hunt: [Hunt Drop 23](/hunting/hunt-drop-23-trojanpony-hunting-the-renamed-updater-b/).

## Infection chain (ATT&CK, analyst-mapped)

1. Fake skill or plugin copy installed (T1195.002)
2. Renamed signed Notepad++ updater runs (T1036.005)
3. Side-loads a malicious libcurl.dll (T1574.002)
4. Defender exclusions added, then gpupdate /force (T1562.001)
5. MopsStealer persists and pulls C2 modules (T1053.005)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Actor | UNKNOWN (no attribution) |
| ATT&CK | Analyst mapping |

## Business risk

A developer laptop holds source code, cloud keys and CI/CD tokens. One poisoned skill can turn into a supply-chain incident downstream.

## What to do now

- Allow-list agent skills and plugins; block installs from unvetted marketplaces.
- Hunt for GUP.exe outside a Notepad++ folder with libcurl.dll beside it, and for new Defender exclusions.
- If it ran: reimage, then rotate every credential from a clean device, GitHub tokens first.
- Review GitHub audit logs for commits nobody on the team made.

## Sources

1. AIR Security (26 Nov 2026): <https://www.air.security/blog-posts/trojanpony>
2. CSO Online (30 Nov 2026): <https://www.csoonline.com/article/4254936/trojanized-ai-coding-skills-steal-credentials-and-propagate-malware.html>
