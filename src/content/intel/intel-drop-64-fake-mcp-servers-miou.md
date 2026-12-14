---
title: "Intel Drop 64 | Fake MCP servers run malware before your AI agent asks"
type: intel-drop
drop: 64
attack: [T1204.002, T1059.006, T1555.003, T1546.015]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "910 live GitHub repos carry the MIOU loader (4 Dec count). No CVE and no agent flaw: the trojanised MCP server itself is the payload."
date: 2026-12-06
---

A malware operation tracked as MIOU is hiding in trojanised Python MCP servers on GitHub that pose as helpers for the Lighter and Aster crypto exchanges. Victims clone a repo and add it to Claude, Cursor or Cline. The moment the agent starts the server, a hidden loader pulls an encrypted payload into memory, before any tool call or approval prompt. No CVE and no agent flaw is involved: the server itself is the payload.

Windows hosts receive Beretta, an infostealer aimed at browsers, wallets and password managers, plus a clipboard hijacker that persists through a COM hijack. A follow-up count on 4 Dec found 910 live repositories carrying the loader, many of them forks of removed originals, boosted by bot-made commits and stars.

Companion hunt: [Hunt Drop 25](/hunting/hunt-drop-25-when-the-mcp-server-runs-before-approval/).

## Attack chain (ATT&CK, analyst-mapped)

1. Fake crypto-exchange MCP server cloned from GitHub (T1204.002)
2. Agent starts it: hidden Python loader runs pre-approval (T1059.006)
3. In-memory infostealer takes browser and wallet data (T1555.003)
4. msedgeview.dll COM hijack swaps copied crypto addresses (T1546.015)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity (two research teams, IOCs published) | HIGH |
| Attribution | NONE NAMED |

## Business risk

AI coding agents run whatever server a developer points them at, with that developer's access. One cloned repo can expose source code, cloud keys and payments.

## What to do now

- Allow MCP servers only from an approved internal list; block ad-hoc GitHub clones.
- Audit agent configs (Claude, Cursor, Cline, Roo) for unknown servers.
- Hunt for msedgeview.dll under EdgeWebView and HKCU CLSID hijacks.
- Treat hits as full compromise: rebuild, rotate keys, move funds from a clean device.

## Sources

1. StepSecurity (4 Dec 2026): <https://www.stepsecurity.io/blog/miou-malicious-mcp-servers-after-disclosure>
2. The Hacker News (3 Dec 2026): <https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html>
3. Cloud Security Alliance (5 Dec 2026): <https://labs.cloudsecurityalliance.org/research/ciso-daily-briefing-20261205/>
