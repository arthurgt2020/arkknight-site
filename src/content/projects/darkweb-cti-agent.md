---
title: Dark Web CTI Research Agent
summary: An AI agent that monitors underground forums, marketplaces and initial access brokers, and turns what it finds into threat intelligence an analyst can check and use.
stack: [LLM agents, Qwen, OSINT, Dark web, CTI]
featured: true
status: active
date: 2026-10-01
flowTitle: How the workflow is designed
flow:
  - label: Sources
    note: Watched, never contacted
    items:
      - { title: Underground forums }
      - { title: Marketplaces }
      - { title: Initial access brokers }
      - { title: Leak sites }
  - label: Agent
    numbered: true
    items:
      - { title: Collect, text: "Gathers new posts and listings that match the watchlist: actors, sectors, regions and keywords." }
      - { title: Extract, text: "Translates the post and pulls out the actor, victim, access type, malware, vulnerabilities and price." }
      - { title: Enrich, text: "Checks the details against open sources and past activity, and maps behaviour to MITRE ATT&CK." }
      - { title: Score, text: "Rates how reliable the source is and how credible the claim is. Unproven claims are marked as claims." }
  - label: Analyst
    gate: true
    items:
      - { title: Review and decide, text: "A person confirms, rejects or sends the finding back for more collection. Nothing is reported without this step." }
  - label: Output
    items:
      - { title: Early warning }
      - { title: Actor profile }
      - { title: Intel Drop }
      - { title: Threat hunt }
---

## The problem

Attacks often leave traces in underground communities before they reach a victim: network access offered for sale, stolen data advertised, or a new tool being promoted. Following all of that by hand is slow, and the useful posts are easy to miss.

This project uses an AI agent to do the repetitive part of dark web OSINT, so an analyst can spend time on judgement.

## What it monitors

- **Threat actors:** new activity, aliases, targets and changes in behaviour
- **Marketplaces and forums:** stolen data, credentials, malware and exploits offered for sale
- **Initial access brokers:** listings that offer a way into a company network, often an early sign of ransomware

## Safety rules

- The agent only observes. It does not contact sellers, buy anything or take part in discussions.
- Collection runs in an isolated environment, separate from personal and work systems.
- A claim made by a threat actor stays labelled as a claim until other evidence supports it.
