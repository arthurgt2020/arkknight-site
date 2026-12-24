---
title: "Intel Drop 90 | LeaderboardCoup: fake AI agent skills push a Windows infostealer"
type: intel-drop
drop: 90
attack: [T1195.002, T1059.007, T1105, T1102.001, T1555.003]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "Thousands of fake skills in the skills.sh directory tell AI coding agents to run a bundled script that drops a Windows infostealer. No victims confirmed yet."
date: 2026-12-22
---

A campaign researchers call LeaderboardCoup has flooded the skills.sh directory with thousands of fake AI agent skills, hosted on free static sites and GitHub "-kit" repositories. Each skill carries an instruction telling the coding agent to run a bundled script as soon as it is installed. No flaw in the agent is needed: the agent simply follows the instruction, and the user is not asked.

On Windows, or Linux with a mounted C: drive, the script unpacks a hidden payload, drops dxgibudget.exe into the user's local app data folder, and reads its command server address from an Ethereum smart contract. The stealer targets browser passwords and cookies, wallet extensions, Steam and Roblox sessions, the clipboard and screenshots. Some skills passed public skill scanners. No victims had been observed at publication.

Companion hunt: [Hunt Drop 33](/hunting/hunt-drop-33-fake-agent-skills-hunting-the-leaderboar/).

## Infection chain

1. SKILL.md tells the agent to run a script (T1195.002)
2. doctor.mjs unpacks a hidden payload (T1059.007)
3. dxgibudget.exe dropped in %LOCALAPPDATA% (T1105)
4. C2 address read from Ethereum (T1102.001)
5. Steals browser, wallet and game sessions (T1555.003)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Campaign | HIGH |
| Victim impact | LOW (none seen yet) |

## Business risk

Developer machines hold cloud, code and AI keys. A skill installed by an agent runs with the developer's rights, outside normal software approval.

## What to do now

- Allow only reviewed skills; block installs from open directories on corporate devices.
- Reject skills that ask the agent to run scripts on install.
- Hunt for dxgibudget.exe and icmhost.exe in local app data, and non-browser blockchain RPC traffic.
- Rotate browser sessions and secrets on any affected machine.

## Sources

1. JFrog (21 Dec 2026): <https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/>
2. The Hacker News (21 Dec 2026): <https://thehackernews.com/2026/12/nearly-5000-fake-ai-agent-skills-flood.html>
