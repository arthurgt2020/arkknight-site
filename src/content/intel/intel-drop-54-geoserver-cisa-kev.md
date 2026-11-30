---
title: "Intel Drop 54 | GeoServer flaws added to CISA KEV"
type: intel-drop
drop: 54
attack: [T1190, T1606.001]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "Two unauthenticated GeoServer bugs (CVE-2026-120705, CVE-2026-129243) are being probed and now sit in CISA KEV; a public chain takes them to remote code execution."
date: 2026-11-29
---

Two unauthenticated GeoServer bugs (CVE-2026-120705, CVE-2026-129243) are being probed, and CISA added them to its Known Exploited Vulnerabilities catalog on 27 Nov. A public chain takes them to remote code execution. Servers patched in August are still exposed; fixed releases are 3.0.2, 2.28.6 and 2.27.7.

## Public RCE chain (ATT&CK, analyst-mapped)

1. `service=x/WFS` skips the role check (T1190)
2. Injected stored query reads config.xml and users.xml
3. Forged admin remember-me cookie (T1606.001)
4. JDBC deserialisation runs commands

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Active probing | HIGH |
| Full chain in the wild | LOW |
| Attribution | None public |

## Business risk

The chain reads GeoServer's admin credential files, giving attackers a quiet path to an admin session and then code execution on the server.

## What to do now

- Upgrade GeoServer to 3.0.2, 2.28.6 or 2.27.7, and block "service" values containing "/"
- Audit GeoServer stored queries for changes nobody made

## Sources

1. HOL (27 Nov 2026): <https://hol.org/blog/cve-2026-120705-geoserver-unauthenticated-rce-chain-cisa-kev>
2. The Hacker News (25 Nov 2026, updated): <https://thehackernews.com/2026/11/hackers-exploit-two-geoserver-flaws-as.html>
3. Security Affairs (28 Nov 2026): <https://securityaffairs.com/204185/hacking/u-s-cisa-adds-drupal-core-and-geoserver-flaws-to-its-known-exploited-vulnerabilities-catalog.html>
