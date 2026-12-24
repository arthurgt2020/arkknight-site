---
title: "Intel Drop 96 | Card skimmers arriving through your suppliers' scripts"
type: intel-drop
drop: 96
actor: QuickFetch
attack: [T1195.002, T1059.007]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "A group tracked as QuickFetch alters supplier-hosted JavaScript to skim cards at checkout and sends the data out over WebRTC."
date: 2026-12-24
---

A group tracked as QuickFetch is stealing card details from large brands, often through their suppliers. It alters JavaScript that suppliers host for them, such as translation, accessibility and privacy tools.

On 22 December a skimmer was found in a certificate authority's shopping cart, loaded through a translation service. A day earlier, two scripts from a privacy software provider had been altered, affecting several retailers. Those were cleaned up the same day.

The skimmer collects card numbers, CVVs and contact details, encrypts them and sends them out over WebRTC. That matters because a content security policy connect-src rule does not block WebRTC, and the skimmer never appears as a file on the site.

## Attack chain

1. Supplier script altered: translation, accessibility and privacy tools used as the way in (T1195.002)
2. Loader checks for checkout pages and runs only on targeted payment pages (T1059.007)
3. Skimmer arrives over WebRTC and never appears as a file on the site
4. Card data encrypted and sent out: a CSP connect-src rule does not block WebRTC

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Group identity | UNKNOWN |

## Business risk

Your payment page is only as safe as the least protected supplier script on it. The likely costs are card fraud, breach notification and lost trust, even when your own servers were never touched.

## What to do now

- List every script on payment pages and remove any that are not essential.
- Alert on unexpected WebRTC connections from checkout pages.
- Compare supplier scripts with known-good copies.
- Check who can write to cloud storage that hosts your scripts.

## Sources

1. Sansec (22 Dec 2026): <https://sansec.io/research/quickfetch-supply-chain-attacks>
