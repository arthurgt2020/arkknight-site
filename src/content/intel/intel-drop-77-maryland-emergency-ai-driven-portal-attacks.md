---
title: "Intel Drop 77 | Maryland declares emergency over \"AI-driven\" attacks on public benefit portals"
type: intel-drop
drop: 77
attack: []
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "Since 4 Dec, attacks on unemployment systems in 17+ US states brought fake claims and changed bank details. Maryland declared a state of emergency on 11 Dec; the AI claim is not independently confirmed."
date: 2026-12-13
---

On 11 Dec, Maryland's governor declared a state of emergency after a wave of what the state calls AI-driven cyber incidents. Its unemployment insurance system, BEACON, is offline, and Maryland National Guard cyber forces are supporting the response.

Maryland is not alone. Since 4 Dec, attacks have hit unemployment systems in at least 17 US states, according to an official briefed by the US Labor Department, and at least seven states took portals offline. Reported activity includes claims filed in the names of deceased people and unusual changes to claimants' email addresses and bank details. The Labor Department calls it an open criminal investigation. No actor is named, and no investigator has published evidence of how AI was used, so treat "AI-driven" as the state's claim, not a confirmed finding.

Why it matters for the GCC: citizen-facing benefit, payment and licensing portals combine identity data with money movement.

## Timeline

1. 4 Dec: attacks on state unemployment systems begin
2. 10 Dec: 17+ states hit; 7+ take portals offline
3. 10 Dec: claims for deceased people; email and bank-detail changes
4. 11 Dec: Maryland state of emergency; National Guard cyber units

## Risk

**12/25 HIGH** (likelihood 3 × impact 4), scored for GCC citizen benefit and payment portals.

## Confidence

| Assessment | Confidence |
|---|---|
| Multi-state activity | MODERATE |
| "AI-driven" claim | LOW |
| Attribution | NONE NAMED |

## Business risk

Fraud at scale forces service shutdowns, delays payments to citizens and damages trust in digital government.

## What to do now

- Add step-up verification and a cooling-off period for bank-detail and email changes.
- Alert on bursts of account changes and new claims from shared infrastructure.
- Check claims against death and identity registries.
- Prepare an offline fallback for critical citizen services.

## Sources

1. Maryland Governor's Office (11 Dec 2026): <https://governor.maryland.gov/news/press-releases/governor-moore-declares-state-emergency-protect-marylanders-against-recent-ai-driven-cyber-inc>
2. Fox Baltimore / TNND (10 Dec 2026): <https://foxbaltimore.com/news/nation-world/cyberattacks-hit-at-least-17-state-unemployment-systems-forcing-portals-offline>
3. eSecurity Planet (10 Dec 2026): <https://www.esecurityplanet.com/threats/news-state-unemployment-portal-outages-cyberattacks/>
