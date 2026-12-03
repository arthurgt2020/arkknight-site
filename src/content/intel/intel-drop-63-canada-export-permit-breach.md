---
title: "Intel Drop 63 | Canada export-permit breach: 125,000 documents affected"
type: intel-drop
drop: 63
attack: []
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "About 125,000 documents affected and 4,600 people and organisations notified. Officials say AI-enabled tools appear involved; no attribution."
date: 2026-12-03
---

Canada says about 125,000 documents were affected in a breach of the foreign ministry's online export-permit system, which handles export and arms import permits. Around 4,600 people and organisations have been identified and notified. The breach was found on 25 November after weeks of unauthorised activity on federal networks; the system was shut down and restored on 28 November. Several other government websites, including a military recruitment site, were temporarily taken down, and officials warned more public services may go offline during patching.

Ministers say the activity appears to involve AI-enabled tools but have not published the evidence, and no attacker has been named. The case follows AI-attributed incidents at the European Commission and the UK welfare department, which points to a trend of fast attacks on public portals.

## Timeline

1. Weeks of unauthorised activity on federal networks
2. 25 Nov: export-permit system breach found
3. 28 Nov: system restored after shutdown
4. 1 Dec: officials warn sites may go offline for patching
5. 2 Dec: 125,000 documents affected, 4,600 notified

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Breach | HIGH (official) |
| AI-enabled tools | LOW (claimed) |
| Attribution | NONE |

No technical indicators published.

## Business risk

Government portals holding trade, defence and applicant data are high-value targets, and emergency patching can itself take citizen services offline.

## What to do now

- Inventory internet-facing permit and licensing portals and their patch levels.
- Review web and database logs for weeks, not days, of quiet access.
- Pre-agree the process to take public services offline for emergency patching.
- Prepare notification templates for affected applicants.

## Sources

1. SecurityWeek/AP (2 Dec 2026): <https://www.securityweek.com/canada-confirms-government-data-stolen-in-cyberattack-as-carney-warns-of-ai-threat/>
2. Infosecurity Magazine (Dec 2026): <https://www.infosecurity-magazine.com/news/canada-nexcol-breach-125000-docs/>
