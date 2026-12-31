---
title: "Intel Drop 100 | ARTEX attack disrupts a US hospital group"
type: intel-drop
drop: 100
attack: []
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "Orlando Health took systems offline on 20 December and blames ARTEX, which it calls an AI-enabled hacking tool."
date: 2026-12-27
---

Orlando Health took selected systems offline on the evening of 20 December after a cyberattack. It blames ARTEX, which it calls an AI-enabled hacking tool.

On 26 December the group said it believes the incident is contained. It isn't back to normal yet. Consultants still have to confirm the environment is clean before restoration planning starts with suppliers, including its patient records vendor. Emergency departments in Florida stayed open, but appointment booking, bill payment and refill requests through the patient portal were unavailable.

ARTEX is an open-source AI framework for penetration testing. The FBI warned in November that cyber actors had turned it against organisations worldwide, healthcare included. We don't know who ran this attack or how they got in. Orlando Health hasn't said if data was taken.

## Timeline

1. 20 December: selected systems taken offline to protect patients
2. 24 December: cyberattack confirmed. Some patient portal records viewable again
3. 26 December: believed contained. Outside experts still checking systems are clean
4. Still unknown: who did it, how they got in, whether data was taken

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Cyberattack | HIGH |
| ARTEX involvement | MODERATE |

## Business risk

Containment took about six days, and recovery comes after that. If you run a hospital or a public service, plan for the weeks you'd spend working on paper.

## What to do now

- List every internet-facing application. Don't forget partner portals and older services.
- Set up automatic isolation and credential revocation, with human review afterwards.
- Alert on bursts of failed logins, fast API queries and "artex" in user agents.
- Rehearse paper processes and a mass password reset.

## Sources

1. Orlando Health (26 Dec 2026): <https://www.orlandohealth.com/updates>
2. WFTV (26 Dec 2026): <https://www.wftv.com/news/local/orlando-health-says-cyberattack-is-contained-begins-planning-system-restoration/PQJJ54ZRPBGVLFUNTTWK7VEEXY/>
3. WESH (24 Dec 2026): <https://www.wesh.com/article/orlando-health-data-breach-ai-hacking-tool-lawsuits/74792304>
4. American Hospital Association (16 Nov 2026): <https://www.aha.org/news/headline/2026-11-16-fbi-google-warn-threat-actors-using-artex-other-ai-platforms-accelerate-cyberattacks>
5. FBI IC3 (5 Dec 2026): <https://www.ic3.gov/PSA/2026/PSA261205>
