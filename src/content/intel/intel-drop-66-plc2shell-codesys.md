---
title: "Intel Drop 66 | PLC2Shell: public exploit code for CODESYS controllers"
type: intel-drop
drop: 66
attack: []
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "CVE-2026-127148, CVSS 9.8, pre-auth remote code execution on CODESYS-based PLCs. Two public PoCs; the Linux and device runtime fix (4.24.0.0) is still pending."
date: 2026-12-06
---

CVE-2026-127148 is an out-of-bounds write in the CODESYS runtime's channel manager that lets an unauthenticated attacker run code on a controller with crafted online-service packets (CVSS 9.8). CODESYS sits inside about 1,000 device types from over 500 manufacturers.

The risk moved this week. A first public proof-of-concept repository appeared on 1 Dec and a second, with an exploit script and demo, on 4 Dec; neither has been independently validated. A 3 Dec scan found 1,094 CODESYS controllers reachable from the internet in 43 countries, none of those reporting a version on a fixed release. Researchers also showed persistence that survives a reboot. Windows products are fixed in 3.5.22.50; Linux, ARM and device runtimes wait for 4.24.0.0, planned for December. No in-the-wild exploitation is reported.

## Timeline

1. 30 Nov: advisory out; Windows runtimes fixed in 3.5.22.50
2. 1 Dec: first public proof-of-concept repository appears
3. 3 Dec: 1,094 controllers found online in 43 countries
4. 4 Dec: second PoC repository with exploit script and demo

ATT&CK for ICS (analyst mapping): T0866 Exploitation of Remote Services, T0883 Internet Accessible Device.

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Flaw and fix (vendor advisory) | HIGH |
| In-the-wild exploitation | NONE REPORTED |

## Business risk

A compromised PLC can stop or alter a physical process. For utilities, oil and gas and manufacturing, that means safety, downtime and contractual exposure, not just data loss.

## What to do now

- Inventory CODESYS-based controllers and engineering hosts, including embedded devices.
- Block TCP 11740 and 1217 from office, guest and internet networks.
- Patch Windows runtimes to 3.5.22.50; get firmware dates from device vendors.
- Run controller integrity checks: patching alone may not reveal compromise.

## Sources

1. CERT@VDE VDE-2026-169 (30 Nov 2026): <https://certvde.com/en/advisories/VDE-2026-169/>
2. Limes Security (2 Dec 2026): <https://plc2shell.com/en/plc2shell-vulnerability/>
3. Ostorlab (3 Dec 2026, updated 5 Dec): <https://blog.ostorlab.co/codesys-control-runtime-pre-auth-rce-cve-2026-127148.html>
