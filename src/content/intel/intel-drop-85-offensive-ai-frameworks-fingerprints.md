---
title: "Intel Drop 85 | Offensive AI frameworks leave fingerprints defenders can hunt"
type: intel-drop
drop: 85
attack: []
risk: { likelihood: 4, impact: 3 }
tlp: CLEAR
summary: "About 14,500 ARTEX-tagged IPs and 7,292 live records across five agentic offensive AI frameworks. Names change; run directories, skill files, prompt strings and certificates stay huntable."
date: 2026-12-20
---

New hunting research published this week maps the infrastructure behind agentic offensive AI frameworks. About 14,500 distinct IPs carried an ARTEX tag as of 16 December, and 7,292 live records spanned ARTEX, CyberStrikeAI, HexStrike AI, StrikeAgent and Cairn. CyberStrikeAI alone shows about 1,200 hosts, mostly on Chinese cloud providers, identifiable by its default self-signed certificate.

The key insight: names change, traces do not. Run directories, skill files, prompt strings and LLM gateway wiring persist, which is how researchers found a campaign that used general-purpose coding agents and no named framework. Some operators even leave API key files in public folders. These tools are dual-use, so a hit is a lead, not proof of intrusion.

## What defenders can hunt

1. Certificates and ports: CyberStrikeAI default certificate, about 1,200 hosts
2. Open directories: API key files left in public folders
3. Agent artefacts: run folders, skill files, prompt strings
4. Behaviour bursts: several scanner tools from one source in seconds

No ATT&CK mapping was published by the sources, and the tools are dual-use.

## Risk

**12/25 HIGH** (likelihood 4 × impact 3).

## Confidence

| Assessment | Confidence |
|---|---|
| Research findings | MODERATE |
| Hit = intrusion | LOW (dual-use tools) |

## Business risk

AI frameworks compress intrusion timelines and let low-skill operators run several attacks at once. Exposed web apps and edge services get probed in fast bursts.

## What to do now

- Add framework certificates, ports and open-directory patterns to your threat-intel pivots.
- Alert on short bursts that mix several scanner tools from one source.
- Inventory internal AI agents for skip-permission flags and unmonitored LLM gateways.
- Treat hits as triage leads and validate before blocking.

## Sources

1. Security Affairs (19 Dec 2026): <https://securityaffairs.com/205921/ai/artex-cyberstrikeai-and-more-tracking-the-rise-of-offensive-ai-frameworks.html>
2. Hunt.io blog, field guide listing (16 Dec 2026): <https://hunt.io/blog>
3. Elastic Security Labs, background (13 Nov 2026): <https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex>
