---
title: Dark Web CTI Research Agent
summary: I'm building a team of AI agents that watches underground forums, marketplaces, access brokers and leak sites, then hands an analyst the findings worth looking at.
stack: [LLM agents, Qwen, OSINT, Dark web, CTI]
featured: true
status: active
date: 2026-10-01
flowTitle: How it works
flow:
  - label: Sources
    note: We watch. We never make contact.
    items:
      - { title: Underground forums, text: "Where actors talk, recruit, and swap tools and tutorials." }
      - { title: Marketplaces, text: "Stolen data, logins, malware and services up for sale." }
      - { title: Initial access brokers, text: "People selling VPN, RDP or admin access to a company's network." }
      - { title: Ransomware leak sites, text: "New victims, countdown timers and published files." }
      - { title: Telegram channels, text: "Hacktivist claims, leak posts and sellers who have moved off the forums." }
      - { title: Stealer logs, text: "Passwords and session cookies stolen from infected devices." }
      - { title: Exploit sellers, text: "Exploits advertised before a flaw is public, or soon after." }
      - { title: Paste and dump sites, text: "Samples posted to prove a breach is real." }
  - label: Collection agent
    note: Only gathers
    numbered: true
    items:
      - { title: Collect, text: "Picks up new posts and listings that match a watchlist of actors, sectors, regions and keywords." }
  - label: Processing agent
    note: Cleans up the raw posts
    numbered: true
    items:
      - { title: Normalise, text: "Translates the post and puts dates, names and prices into the same format." }
      - { title: Deduplicate, text: "Merges reposts of the same listing, but remembers everywhere it showed up." }
      - { title: Extract, text: "Pulls out who is posting, who the victim is, what is being sold and for how much." }
  - label: Analysis agent
    note: Works out what it means
    numbered: true
    items:
      - { title: Enrich, text: "Looks for the same details in open sources and past activity, then maps the behaviour to MITRE ATT&CK." }
      - { title: Score, text: "Asks two things: can we trust this source, and does the claim hold up? Anything unproven is marked as a claim." }
      - { title: Set severity, text: "Low, medium, high or critical, depending on the score and the damage it could do." }
  - label: Judge agent
    note: A separate agent with the last check
    numbered: true
    items:
      - { title: Judge, text: "Goes over the evidence, the score and the severity. If something looks weak, it goes back. If it holds up, it goes to the analyst." }
  - label: Analyst
    gate: true
    items:
      - { title: Review and decide, text: "A person makes the final call. They can see the actor's and the source's history: what they did before, what they claimed and how often it was true. Then they confirm it, reject it or ask for more." }
  - label: Output
    items:
      - { title: Early warning }
      - { title: Actor profile }
      - { title: Threat intelligence report }
      - { title: Threat hunt }
---

## Why I'm building it

Attacks often show up in underground communities before they reach a victim. Someone sells access to a network, advertises stolen data or promotes a new tool. Reading all of that by hand takes hours, and it's easy to miss the one post that matters.

So I'm giving the repetitive part of dark web OSINT to AI agents. The analyst gets that time back for the part that needs a person: deciding what it means.

## Why more than one agent

Each agent has one job, so it's easy to see where something went wrong. The judge doesn't collect or score anything, which means it looks at every finding with fresh eyes. The analyst always has the final say.

## What it looks for

- **Access for sale:** often one of the first signs that ransomware may follow
- **Exposed data and accounts:** leaked records, passwords and session cookies tied to an organisation
- **New tools and exploits:** malware, phishing kits and vulnerabilities being promoted
- **Changes in an actor:** a new alias, a new partner, a new target

## Why history matters

One post on its own doesn't tell you much. The workflow keeps a record of every actor and source, so a new claim can be compared with what they said and did before. Someone who keeps recycling old leaks shouldn't get the same attention as someone whose claims have checked out.

## Ground rules

- The agents only watch. They don't message sellers, buy anything or join conversations.
- Collection runs in an isolated environment, away from personal and work systems.
- If a threat actor says it, it stays a claim until something else backs it up.
