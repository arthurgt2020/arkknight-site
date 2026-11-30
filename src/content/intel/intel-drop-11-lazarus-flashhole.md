---
title: "Intel Drop 11 | Lazarus Operation FlashHole (Kaspersky), South Korea"
type: intel-drop
drop: 11
actor: Lazarus
attack: [T1566.002, T1055, T1543.003, T1036.005, T1574.001, T1087.002, T1102.002, T1567.002]
risk: { likelihood: 1, impact: 4 }
tlp: CLEAR
summary: "Kaspersky dissects Operation FlashHole: Lazarus abused mandatory Korean security software to inject into fsquirt.exe, persist as a fake Microsoft service and use GitHub and Dropbox APIs for C2."
date: 2026-10-22
---

Kaspersky dissected Operation FlashHole, a Lazarus campaign against South Korean organisations (Kaspersky rates the Lazarus link medium–high). Phishing lures on GitHub Pages led victims to a chain that abused mandatory Korean security software, injected into a Windows binary and used cloud APIs for command and control. Kaspersky also notes concurrent COPPERHEDGE activity linked to Gunra ransomware.

Companion hunt: [Hunt Drop 4](/hunting/hunt-drop-04-lazarus-flashhole/).

## Attack chain (ATT&CK, analyst-mapped)

1. Phishing links to fake résumé and interior-design sites on GitHub Pages (T1566.002)
2. `INISAFECrossWebEXSvc.exe` launches `fsquirt.exe`, injected with TechHub shellcode (T1055)
3. Renamed `PrintFilterPipelineSvc.exe` runs as a SYSTEM "Microsoft Service" (T1543.003, T1036.005)
4. TouchShift side-loaded as `mscoree.dll` (T1574.001)
5. AdFinder LDAP discovery (T1087.002)
6. GitHub and Dropbox APIs for C2 and exfiltration (T1102.002, T1567.002)

## Risk

**4/25 LOW** (likelihood 1 × impact 4) for GCC endpoints: the entry vector depends on Korean software. The same tradecraft by other actors scores 8/25 Medium. Analyst score from Hunt Drop 4.

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Lazarus attribution | Kaspersky: medium–high |

## Business risk

Where it lands, SYSTEM-level persistence, AD mapping and browser-secret theft give a long-lived foothold. Korean-owned firms and suppliers running CrossWeb EX are the most exposed.

## Sources

1. Kaspersky Securelist (21 Oct 2026): <https://securelist.com/lazarus-operation-flashhole/121541/>
2. BleepingComputer (21 Oct 2026): <https://www.bleepingcomputer.com/news/security/lazarus-hackers-use-post-quantum-cryptography-for-malware-delivery/>
