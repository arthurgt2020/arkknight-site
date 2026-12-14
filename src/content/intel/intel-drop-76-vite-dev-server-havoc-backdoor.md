---
title: "Intel Drop 76 | Vite dev-server flaw exploited to plant a Havoc backdoor"
type: intel-drop
drop: 76
attack: [T1190, T1105, T1027.003, T1055.012, T1071.001]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "CVE-2026-140097 (CVSS v4 9.1) lets unauthenticated attackers run code on network-exposed Vite dev servers. Attackers dropped a Rust loader hiding a Havoc implant. CISA KEV on 11 Dec."
date: 2026-12-13
---

CISA added CVE-2026-140097 to its Known Exploited Vulnerabilities catalog on 11 Dec, a day after researchers documented in-the-wild attacks. The flaw (CVSS v4 9.1) lets an unauthenticated attacker read files and run code on a Vite development server reachable from the network (started with --host or server.host). Default localhost setups and production builds are not affected.

The observed chain: crafted requests to Vite virtual-module paths, then whoami and hostname, then curl or certutil fetches "cellbudget.exe", a Rust loader posing as a battery app. It hides encrypted shellcode in an embedded chemistry table and runs a customised Havoc C2 implant that hollows dllhost.exe and beacons over HTTPS every 30 seconds, disguised as Kubernetes API traffic. Privilege-escalation tools and a kernel-driver dropper were also staged. No actor is named.

Companion hunt: [Hunt Drop 28](/hunting/hunt-drop-28-hunting-the-vite-dev-server-takeover/).

## Attack chain (ATT&CK, analyst-mapped)

1. Crafted request to a Vite virtual-module path (T1190)
2. node → whoami; curl or certutil pulls the loader (T1105)
3. Rust loader hides shellcode in a chemistry table (T1027.003)
4. Hollows dllhost.exe; HTTPS beacon every 30 seconds (T1055.012, T1071.001)

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation activity | HIGH |
| Attribution | NONE NAMED |

Patching does not remove the implant.

## Business risk

Developer machines and preview servers often hold cloud keys, tokens and source code. One exposed dev server can become a path into production.

## What to do now

- Upgrade to Vite 8.3.7, 8.2.5, 8.1.7, 7.3.8 or 6.4.6 (vite-plus 1.5.1); move off Vite 4 and 5.
- Find and remove internet-exposed dev servers.
- Treat exposed hosts as compromised: patching does not remove the implant. Rotate secrets.
- Hunt for node.exe spawning curl, certutil or PowerShell.

## Sources

1. Unit 42 (10 Dec 2026): <https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-10-in-the-wild-exploitation-of-CVE-2026-140097.txt>
2. Wiz (CVE published 30 Nov 2026): <https://www.wiz.io/vulnerability-database/cve/cve-2026-140097>
3. Vinish.Dev, CISA KEV addition (11 Dec 2026): <https://vinish.dev/vite-cve-2026-140097-cisa-kev-exploited>
