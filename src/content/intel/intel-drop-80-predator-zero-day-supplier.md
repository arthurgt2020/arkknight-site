---
title: "Intel Drop 80 | US firm named as supplier of Predator spyware zero-days"
type: intel-drop
drop: 80
actor: Intellexa (Predator)
attack: []
risk: { likelihood: 2, impact: 5 }
tlp: CLEAR
summary: "A joint investigation assesses that Kryptos Logic supplied iOS, Android and Chrome exploits used by Intellexa's Predator spyware from 2021 to 2024. The company says it stopped after US sanctions. All the flaws are patched."
date: 2026-12-15
---

Commercial spyware does not run on its own exploits. A new investigation names who allegedly built some of them.

A joint investigation published on 14 December assesses that Kryptos Logic, a US security company, supplied zero-day exploits used by Intellexa's Predator spyware between 2021 and 2024. The evidence cited includes a 2020 Israeli court filing describing a revenue-sharing supply deal, shared exploit naming conventions, and a build label in an exploit chain captured in Egypt. The researchers assess that supply continued after Intellexa was placed on the US Entity List in July 2023. Confirmed targets include a Greek journalist and an Egyptian opposition politician. Kryptos Logic confirmed a past relationship and says it stopped after the US Treasury designation; it disputed the terminology. All the vulnerabilities discussed are patched.

## Timeline (per investigation)

1. 2020: a revenue-sharing supply deal is described in an Israeli court filing
2. 2021–2024: iOS, Android and Chrome exploit chains used in Predator; a journalist and a politician hit
3. July 2023 / March 2024: US Entity List, then sanctions; supply assessed to continue
4. 14 December 2026: investigation published; the company disputes the framing; all flaws now patched

## Risk

**10/25 HIGH** (likelihood 2 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Supplier link | MODERATE |
| Smack chain attribution | HIGH (per lab) |

## Business risk

Executives, negotiators and government-facing staff remain prime spyware targets. The finding shows that exploit supply chains outlast sanctions, so patch speed on mobile devices is a frontline control.

## What to do now

- Enforce minimum mobile OS and browser versions for senior and high-risk staff.
- Offer Lockdown Mode or equivalent hardening to those users.
- Add commercial spyware to the threat model for executive protection.

## Sources

1. Amnesty International Security Lab (14 Dec 2026): <https://securitylab.amnesty.org/latest/2026/12/the-spyware-supply-chain-behind-intellexas-zero-day-arsenal/>
2. The Hacker News (14 Dec 2026): <https://thehackernews.com/2026/12/researchers-identify-kryptos-logic-as.html>
3. CyberInsider (14 Dec 2026): <https://cyberinsider.com/kryptos-logic-intellexa-predator-spyware-exploits/>
