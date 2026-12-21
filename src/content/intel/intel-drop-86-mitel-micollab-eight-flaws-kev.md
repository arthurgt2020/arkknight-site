---
title: "Intel Drop 86 | Mitel MiCollab: eight flaws exploited, now in CISA KEV"
type: intel-drop
drop: 86
attack: [T1190, T1505.003, T1068, T1558.003]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "Mitel confirms exploitation of eight MiCollab and MiVB SVI flaws, added to CISA KEV on 18 December. Fixes: MiCollab 10.3 HF1 and MiVB SVI R2.1.0.9-6."
date: 2026-12-20
---

Mitel has confirmed active exploitation of eight vulnerabilities in MiCollab and MiVoice Business Solution Virtual Instance (MiVB SVI), part of a 15-CVE advisory first issued on 2 December and updated on 17 December. CISA added the eight to its Known Exploited Vulnerabilities catalog on 18 December, with a 21 December federal deadline. The flaws include SQL injection, OS command injection, unrestricted file upload and hard-coded credentials, mostly in the AWV conferencing component.

No actor is named for this wave. Earlier MiCollab intrusions this quarter used web shells, root escalation and domain credential reuse, and researchers reported several separate operators hunting for exposed servers.

## Likely attack path

1. Exposed AWV portal: internet-facing conferencing on 80/443 (T1190)
2. Injection or upload: command injection, SQLi, file upload, web shell (T1505.003)
3. Root on the appliance: privilege escalation seen in an earlier intrusion (T1068)
4. Domain credentials: LDAP reuse and Kerberoasting against the DC (T1558.003)

Steps 2–4 follow the earlier MiCollab intrusion pattern.

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation | HIGH (vendor + CISA) |
| Actor | UNKNOWN |

## Business risk

Collaboration servers often sit at the internet edge and share credentials with the directory. A compromise can become a path into Active Directory.

## What to do now

- Upgrade to MiCollab 10.3 HF1 (10.3.0.105) or MiVB SVI R2.1.0.9-6.
- Block internet access to AWV on ports 80/443 and apply Mitel's hardening guidance.
- Hunt for new web files and unusual processes on MiCollab hosts.
- Reset domain passwords that may match MiCollab passcodes.

## Sources

1. Mitel MISA-2026-0015 (updated 17 Dec 2026): <https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015>
2. SecurityOnline (updated 19 Dec 2026): <https://securityonline.info/mitel-micollab-mivb-svi-zero-day-exploited/>
3. CISA KEV alert via Vulners (18 Dec 2026): <https://vulners.com/cisa/CISA:FBCC9D4FBC0D968A5681CA2F07985872>
4. The Hacker News, background (14 Dec 2026): <https://thehackernews.com/2026/12/mitel-issues-revised-micollab-hardening.html?m=0>
