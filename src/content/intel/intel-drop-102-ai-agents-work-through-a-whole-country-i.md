---
title: "Intel Drop 102 | AI agents work through a whole country in 16 hours"
type: intel-drop
drop: 102
actor: CaravanCrawler
attack: [T1595.002, T1190, T1078.001, T1552.001]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "CaravanCrawler: one operator pointed AI agents at all 224 IPv4 prefixes announced for Uzbekistan. Their logs claim access to 37 systems, one a honeypot."
date: 2026-12-29
---

In October, someone pointed an open-source AI penetration-testing framework at Uzbekistan. All of it: 224 IPv4 prefixes, in about 16 hours. It only came to light because the operator left the working files on an open web server.

The operator is tracked as CaravanCrawler. A lead agent split the work between sub-agents and a critic agent reviewed the findings. They recorded 9,378 hosts and logged access to 37 systems, including government, finance and telecoms. One was a honeypot. These are the agents' own records, so don't read them as confirmed breaches.

The agents didn't need new bugs. They used public flaws such as ProxyShell from 2021, default credentials, secrets in public repositories and databases with no login. When told to test a dump of about 400,000 stolen credentials on government and bank portals, they refused. The operator moved on to Exchange servers.

Companion hunt: [Hunt Drop 39](/hunting/hunt-drop-39-caravancrawler-16-hours-one-operator/).

## Attack chain

1. Map everything: agents recorded 9,378 internet-facing hosts (T1595.002)
2. Use bugs that are already public: Exchange, Zimbra, Jenkins, GitLab, Check Point (T1190)
3. Walk in with default passwords, or through Redis, MongoDB and Consul with no login at all (T1078.001)
4. Collect exposed secrets: credentials committed to public repositories (T1552.001)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Campaign | MODERATE |
| Operator | NOT IDENTIFIED |

## Business risk

One person can now work through a country's exposed systems in under a day. Nothing about the method is specific to Uzbekistan, so GCC networks aren't exempt (analyst assessment).

## What to do now

- Patch internet-facing Exchange, Zimbra, Jenkins, GitLab and Check Point systems first.
- Put management interfaces behind a VPN or an IP allowlist.
- Scan your public repositories for committed secrets, then rotate what you find.
- Alert on one source probing many different services.

## Sources

1. Group-IB (28 Dec 2026): <https://www.group-ib.com/blog/caravancrawler-ai-agents-uzbekistan/>
2. Neowin (28 Dec 2026): <https://www.neowin.net/news/ai-agents-breaking-into-dozens-of-systems-exposed-by-hackers-big-blunder/>
