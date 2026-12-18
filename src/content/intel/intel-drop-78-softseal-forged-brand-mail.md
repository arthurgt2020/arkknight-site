---
title: "Intel Drop 78 | SoftSeal: forged brand email that passed SPF, DMARC and ARC"
type: intel-drop
drop: 78
attack: [T1656, T1566]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "A campaign active since October chained standard Microsoft 365 features so forged mail from 101 brands passed SPF, DMARC and ARC. Microsoft shipped a fix on 6 December."
date: 2026-12-15
---

For years we have told users to trust mail that passes DMARC. SoftSeal shows why that advice needs a caveat.

Researchers report a phishing campaign, active since October 2026, that chained four standard Microsoft 365 features. The attacker opened a free tenant, linked a rented server through an inbound connector, and added a forged header carrying an IP from the target brand's SPF record. Microsoft's Enhanced Filtering recorded the spoofed check as an SPF pass, sealed it, and relayed the mail through Microsoft's own outbound servers. Mail impersonating 101 brands, including GitHub, Cisco and Hilton, reached inboxes as authenticated. Any domain whose SPF record includes Microsoft 365 was exposed. Microsoft shipped an out-of-band fix on 6 December and reports no unauthorised access to Microsoft 365 tenants.

Companion hunt: [Hunt Drop 29](/hunting/hunt-drop-29-softseal-hunting-brand-mail-that-passes/).

## Attack chain (per researchers)

1. Free Microsoft 365 tenant: the attacker links a rented server via an inbound connector
2. Forged header with a brand SPF IP: Enhanced Filtering records the spoofed check as an SPF pass (T1656)
3. Microsoft seals and relays: mail leaves via Microsoft outbound servers, ARC-sealed
4. The inbox trusts it: 101 brands spoofed since October; fixed 6 December; now silent (T1566)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Volume estimate | LOW (one researcher) |

## Business risk

Staff and the public who rely on "verified sender" signals could hand over credentials to mail that looked fully authenticated. The fix closes the route, but messages already delivered remain in mailboxes.

## What to do now

- Search mail since October for Microsoft-relayed messages where the sending tenant does not match the From domain.
- Check whether your own SPF record includes Microsoft 365, and watch for lookalike abuse.
- Remind users that a passed authentication check is not proof of a safe sender.

## Sources

1. Guardio Labs (14 Dec 2026): <https://guard.io/labs/softseal---microsoft-365-flaw-let-attackers-forge-emails-from-major-brands>
2. The Hacker News (14 Dec 2026): <https://thehackernews.com/2026/12/microsoft-365-flaw-let-attackers-spoof.html>
