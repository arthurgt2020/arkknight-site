---
title: "Intel Drop 82 | Barracuda ESG zero-day exploited for root access"
type: intel-drop
drop: 82
attack: [T1190, T1059, T1070]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "CVE-2026-151754 (CVSS 9.2): unauthenticated command injection in Barracuda's Email Security Gateway. Limited exploitation confirmed: root access, persistent files, wiped logs. Fixed 16 Dec."
date: 2026-12-17
---

Barracuda has confirmed exploitation of CVE-2026-151754 (CVSS 9.2), an unauthenticated OS command injection in the Email Security Gateway. Crafted mail metadata lands in a mail log entry; when a web endpoint processes that entry, the attacker's commands run. Barracuda says a limited number of appliances were hit, with attackers gaining root, installing persistent malicious files and removing log entries.

Mail gateways sit at the edge, see every message and are rarely monitored like servers. The fix shipped on 16 Dec as patch BNSF-40690 (9.2.x–9.4.x) or firmware 9.4.0.033. Versions 9.1.x and older get no patch and must upgrade. The vendor warns the patch does not remove files or changes an attacker already made. No actor has been named and no public indicators are available yet.

## Attack chain

1. Crafted mail metadata lands in a mail log entry (T1190)
2. Command injection: a log web endpoint runs OS commands (T1059)
3. Root and persistence: malicious files left on the appliance
4. Covering tracks: appliance log entries removed (T1070)

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation | HIGH |
| Attribution | NO ACTOR NAMED |

Patching does not remove files or changes an attacker already made.

## Business risk

A compromised mail gateway can expose sensitive email, enable fraud and give attackers a quiet foothold in the network.

## What to do now

- Confirm BNSF-40690 or 9.4.0.033 is applied and turn on automatic patching.
- Restrict the web interface to trusted management networks.
- Look for unexpected files, scheduled tasks and gaps in appliance logs; contact the vendor if found.

## Sources

1. Barracuda (16 Dec 2026): <https://trust.barracuda.com/security/cve-2026-151754>
2. Mandiant (16 Dec 2026): <https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0059.md>
3. SecurityOnline (16 Dec 2026): <https://securityonline.info/barracuda-esg-command-injection-cve-2026-151754/>
