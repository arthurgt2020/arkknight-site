---
title: "Intel Drop 92 | Quantum CatDV zero-day exploited to create rogue admin accounts"
type: intel-drop
drop: 92
attack: [T1190, T1136, T1078]
risk: { likelihood: 3, impact: 3 }
tlp: CLEAR
summary: "Attackers created administrator accounts on CatDV Server 10.8.0 without signing in. One confirmed incident; fixed in 10.8.1."
date: 2026-12-22
---

Quantum has confirmed that attackers exploited previously unknown flaws in CatDV Server, its media asset management platform, at one organisation running version 10.8.0. The attackers created administrator accounts without signing in, logged in with them, and used the reporting feature to write files to the server. Quantum reports no confirmed data deletion or corruption.

Public reporting ties two CVEs to the bulletin: CVE-2026-156441, which allows unauthenticated admin account creation, and CVE-2026-156442, an authenticated SQL injection. Quantum lists all CatDV Server versions as affected and fixed the issue in 10.8.1. No threat actor, indicators or wider victim count have been published.

## What happened

1. Admin account created without signing in, CVE-2026-156441 (T1190, T1136)
2. Signed in with the rogue admin (T1078)
3. Reporting feature wrote files to the server
4. Authenticated SQL injection, CVE-2026-156442

## Risk

**9/25 MEDIUM** (likelihood 3 × impact 3).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation | HIGH (vendor confirmed) |
| CVE details | MODERATE (single report) |

## Business risk

Media and broadcast teams keep unreleased content and archives in CatDV. A rogue admin can read, alter or stage files on the server, and file writes can be a step toward code execution.

## What to do now

- Upgrade CatDV Server to 10.8.1, or take internet-facing servers offline until patched.
- Review all admin accounts and remove any you did not create.
- Run the CatDV service as a non-system user and restrict internet access.
- Check server logs and look for unexpected executable files.

## Sources

1. Quantum (Dec 2026): <https://www.quantum.com/en/service-support/security-bulletins/december-2026-zero-day-catdv-vulnerability?hsLang=en>
2. Cyber Security News (21 Dec 2026): <https://cybersecuritynews.com/quantum-catdv-zero-day-exploited/>
