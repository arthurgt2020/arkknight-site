---
title: Dark Web CTI Research Agent
summary: An AI agent that monitors underground forums, marketplaces, initial access brokers and leak sites, and turns what it finds into threat intelligence an analyst can check and use.
stack: [LLM agents, Qwen, OSINT, Dark web, CTI]
featured: true
status: active
date: 2026-10-01
flowTitle: How the workflow is designed
flow:
  - label: Sources
    note: Watched, never contacted
    items:
      - { title: Underground forums, text: "Discussions, recruitment, tools and tutorials shared between actors." }
      - { title: Marketplaces, text: "Stolen data, credentials, malware and services offered for sale." }
      - { title: Initial access brokers, text: "Listings that sell VPN, RDP or admin access to a company network." }
      - { title: Ransomware leak sites, text: "New victim claims, countdowns and published data." }
      - { title: Telegram channels, text: "Hacktivist claims, leak announcements and sellers moving off forums." }
      - { title: Stealer logs, text: "Passwords and session cookies taken from infected devices." }
      - { title: Exploit sellers, text: "Exploits and vulnerabilities advertised before or soon after disclosure." }
      - { title: Paste and dump sites, text: "Leaked samples posted as proof of a breach." }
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
      - { title: Review and decide, text: "The analyst sees the finding beside the threat actor's history and the source's history: past activity, earlier claims and how often they proved true. They then confirm it, reject it or ask for more collection." }
  - label: Output
    items:
      - { title: Early warning }
      - { title: Actor profile }
      - { title: Threat intelligence report }
      - { title: Threat hunt }
---

## The problem

Attacks often leave traces in underground communities before they reach a victim: network access offered for sale, stolen data advertised, or a new tool being promoted. Following all of that by hand is slow, and the useful posts are easy to miss.

This project uses an AI agent to do the repetitive part of dark web OSINT, so an analyst can spend time on judgement.

## What it looks for

- **Access for sale:** a way into a company network, often an early sign of ransomware
- **Exposed data and accounts:** leaked records, passwords and session cookies linked to an organisation
- **New tools and exploits:** malware, phishing kits and vulnerabilities being promoted
- **Actor activity:** new aliases, partnerships, targets and changes in behaviour

## Why history matters

A single post says little on its own. The agent keeps a record of each threat actor and each source, so a new claim can be compared with what they said and did before. An actor who recycles old leaks is treated differently from one whose claims have been confirmed.

## Safety rules

- The agent only observes. It does not contact sellers, buy anything or take part in discussions.
- Collection runs in an isolated environment, separate from personal and work systems.
- A claim made by a threat actor stays labelled as a claim until other evidence supports it.
