---
title: "Intel Drop 57 | Rhysida affiliate runs intrusions with an AI assistant"
type: intel-drop
drop: 57
actor: Rhysida
attack: [T1133, T1190, T1003.006, T1484.001, T1490, T1486]
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "Researchers assess with high confidence that a Rhysida ransomware affiliate used the open-source OpenCode coding assistant in its day-to-day workflow."
date: 2026-12-01
---

New research assesses with high confidence that a Rhysida ransomware affiliate used the open-source OpenCode coding assistant as part of its day-to-day workflow. The human operator set scope and approved sensitive actions; per-target notes let AI sessions resume where they stopped.

The tradecraft is familiar, just faster: leaked VPN credentials without MFA, a default admin password, and a Metabase SQL injection (CVE-2026-72898) for entry. Then credential dumping including DCSync, a GPO that switches off Defender protections, Veeam backup deletion by scheduled task, and encryption only once deletion finished. A school network's file and backup servers were encrypted; a script aimed at a healthcare organisation's backups was prepared. Cloud backups under compliance retention survived.

## Attack chain (ATT&CK, analyst-mapped)

1. Leaked VPN logins or Metabase SQL injection (T1133, T1190)
2. Credential dumping including DCSync (T1003.006)
3. GPO turns off Defender protections (T1484.001)
4. Veeam backup files deleted first (T1490)
5. Rhysida encryption (.rhysida) (T1486)

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | MODERATE |
| AI assistant use | MODERATE |
| Source | Single vendor report |

## Business risk

AI assistants lower the skill bar for affiliates. The outcome is still the same: encrypted servers, stolen data and destroyed backups.

## What to do now

- Enforce MFA on every VPN and remote-access gateway; remove default credentials.
- Patch Metabase and restrict its password-reset endpoint.
- Alert on GPO changes that disable Defender and on Veeam file deletion.
- Keep at least one immutable backup copy, and treat AI coding agents on admin hosts as privileged software.

## Sources

1. CloudSEK (29 Nov 2026): <https://www.cloudsek.com/blog/rhysida-ransomware-ai-assisted-cyberattacks>
2. Cyber Security News (30 Nov 2026): <https://cybersecuritynews.com/ransomware-hackers-use-ai-assistant/>
