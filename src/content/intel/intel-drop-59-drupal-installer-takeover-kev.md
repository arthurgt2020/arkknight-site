---
title: "Intel Drop 59 | Drupal installer takeover CVE-2026-136716 in KEV"
type: intel-drop
drop: 59
attack: [T1190, T1098]
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "Drupal sites left in unusual or incomplete install states can be taken over, including production sites. Exploited in the wild and added to CISA KEV."
date: 2026-12-01
---

Drupal's latest core advisory (rated Highly critical, 21/25) closes a gap left by an earlier installer fix. Sites in unusual or incomplete install states, including production sites, could still be taken over, and the vulnerable state is not visible in the admin interface. The vendor says it is being exploited in the wild, and CISA has added it to the Known Exploited Vulnerabilities catalog.

Fixed releases are 11.4.14, 11.3.23 and 10.6.23, but upgrading is not enough on its own: update.php must run so an update hook can repair existing sites. Drupal 11.2.x and 10.5.x and below are end-of-life and get no fix. Any site that left its installer reachable after the earlier advisory may already be compromised, and compromised sites may no longer look vulnerable.

## Defender actions

1. Update to 11.4.14, 11.3.23 or 10.6.23
2. Run update.php to fix existing sites
3. Lock down install.php on every site (T1190)
4. Review user 1 changes and its email (T1098)
5. Treat exposed installers as compromised

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation | HIGH |
| Actor | UNNAMED |
| ATT&CK | Analyst mapping |

## Business risk

Government and enterprise portals often run Drupal. A takeover means defacement, data exposure or a trusted site used to attack your visitors.

## What to do now

- Upgrade to 11.4.14, 11.3.23 or 10.6.23 and run update.php.
- Block remote access to install.php on every site.
- Check logs for changes to or by user 1, confirm its email is yours and reset its password.
- Plan migration off end-of-life branches.

## Sources

1. Drupal (25 Nov 2026): <https://www.drupal.org/sa-core-2026-019>
2. Qualys (30 Nov 2026): <https://threatprotect.qualys.com/2026/11/30/cisa-warns-of-drupal-core-access-bypass-vulnerability-cve-2026-136716/>
