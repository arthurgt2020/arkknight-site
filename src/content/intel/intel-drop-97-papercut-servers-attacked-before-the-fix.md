---
title: "Intel Drop 97 | PaperCut servers attacked before the fix ships"
type: intel-drop
drop: 97
attack: [T1190, T1136, T1070]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "PaperCut NG/MF print servers reachable from the internet are being targeted through flaws that had no fix when this was published."
date: 2026-12-27
---

If you run PaperCut NG/MF, don't wait for the patch. The vendor says its print management servers are being targeted through flaws that haven't been fixed yet. It describes AI-generated, multi-step exploit chains against servers that can be reached from the internet.

Fixed versions 26.0.8 and 25.0.15 are due on 29 December at 03:00 Dubai time. CVE numbers come with them. Version 24 and older won't get a fix, so those sites need to move to version 26 first.

There's a precedent. A campaign that began on 31 August compromised 440 PaperCut instances in 48 countries, and the attackers reached domain admin at 12 victims. PaperCut doesn't know if the same group is behind this one.

Companion hunt: [Hunt Drop 36](/hunting/hunt-drop-36-papercut-under-attack-hunt-the-print-ser/).

## What we know

1. AI-generated, multi-step exploit chains: PaperCut's description, with no CVE numbers published yet (T1190)
2. Unknown admin accounts are a warning sign, and so are accounts created and later deleted (T1136)
3. Look for a missing or edited server.log, and plugins you didn't install in server/lib-ext/ (T1070)
4. Fix due 29 December, 03:00 Dubai time: 26.0.8 and 25.0.15, with no fix for version 24 or older

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation | MODERATE |
| AI-generated claim | LOW |

## Business risk

Print servers often connect to the staff directory, and they're rarely watched as closely as other systems. One exposed server could give an intruder a path to the wider network while holiday cover is thin.

## What to do now

- Block inbound internet access today, including through reverse proxies.
- Check for admin accounts you don't recognise, plugins you didn't install in server/lib-ext/ and a missing or edited server.log.
- Book the upgrade for the morning of 29 December. PaperCut expects bots to weaponise the fixes within 24 to 48 hours.
- If you find signs of compromise, rebuild the server from a clean backup.

## Sources

1. PaperCut (24 Dec 2026): <https://www.papercut.com/kb/Main/advance-notice-papercut-ng-mf-security-update-scheduled-for-tuesday-29-december-2026/>
2. eSentire (24 Dec 2026): <https://www.esentire.com/security-advisories/papercut-ng-mf-zero-day-vulnerabilities-exploited-in-ai-assisted-attacks>
3. Security Affairs (25 Dec 2026): <https://securityaffairs.com/206388/security/papercut-warns-of-exploit-chains-targeting-internet-exposed-servers.html>
4. Cloud Security Alliance (26 Dec 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-papercut-second-ai-exploit-wave-20261226-c/>
5. GreyNoise (9 Sep 2026): <https://www.greynoise.io/blog/ai-orchestrated-campaign-against-papercut-ng-mf>
