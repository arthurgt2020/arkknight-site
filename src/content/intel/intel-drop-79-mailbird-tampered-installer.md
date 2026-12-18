---
title: "Intel Drop 79 | Mailbird Next for Windows: tampered installer and update"
type: intel-drop
drop: 79
attack: [T1195.002]
risk: { likelihood: 2, impact: 4 }
tlp: CLEAR
summary: "Some Mailbird Next 4.38.2 Windows installers and in-app updates carried broad-access malware. Version 4.39.1 detects and removes it; the vendor cannot confirm whether the access was used."
date: 2026-12-15
---

Another reminder that an official update from a known vendor can still be the delivery route.

In a security notice dated 14 December, Mailbird said a limited number of Mailbird Next for Windows users on version 4.38.2 (64-bit) received modified installers and in-app update packages carrying malware. Tampered and genuine packages shared the same version number, so not every 4.38.2 install is affected. The vendor describes the malware as broad-access: it gave a potential attacker a way into the computer rather than targeting Mailbird data, and the vendor cannot confirm whether that access was used. Version 4.39.1 detects the malware, alerts the user and removes it. Mac and mobile users are not affected. The vendor has published a malicious domain and the tampered installer hash. How the build was tampered with, and who did it, has not been disclosed.

## What happened (per vendor)

1. 4.38.2 x64 build tampered: some installers and in-app updates, with the same version number (T1195.002)
2. Broad-access malware: gives an attacker a way in; use of the access is unconfirmed
3. Known indicators: bleakmidnight[.]com and a published installer hash
4. Fix: 4.39.1 detects, alerts and removes; Mac and mobile are unaffected

## Risk

**8/25 MEDIUM** (likelihood 2 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Tampering | HIGH (vendor notice) |
| Attacker use of access | LOW |

## Business risk

An email client holds mailbox sessions and passwords. A remote-access foothold on such a machine can lead to account takeover, business email compromise and lateral movement.

## What to do now

- Inventory Windows endpoints for Mailbird Next 4.38.2 and update to 4.39.1 or later.
- Block the published domain and installer hash, then search logs for both.
- Rotate passwords, app passwords and sessions for mail accounts used on affected machines.
- Consider a clean rebuild where the indicators are found.

## Sources

1. Mailbird (14 Dec 2026): <https://nextsupport.getmailbird.com/hc/en-us/articles/45749954894359-Security-notice-Mailbird-Next-for-Windows-4-38-2>
2. The Hacker News (14 Dec 2026): <https://thehackernews.com/2026/12/malware-found-in-official-mailbird.html>
