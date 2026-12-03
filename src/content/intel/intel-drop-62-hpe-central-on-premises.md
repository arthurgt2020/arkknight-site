---
title: "Intel Drop 62 | HPE Central On-Premises: 13 critical flaws, fix out"
type: intel-drop
drop: 62
attack: []
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "Hard-coded SSH credentials (CVSS 10.0) can give unauthenticated admin control of HPE Central On-Premises 2.5.8.12 and below. Fixed in 2.5.8.13; no exploitation reported."
date: 2026-12-03
---

HPE has fixed 13 critical-rated vulnerabilities in HPE Networking Central On-Premises (COP) versions 2.5.8.12 and below. Two are rated CVSS 10.0. CVE-2026-137285 is a hard-coded credential that lets an unauthenticated attacker log in over SSH with full admin control of the appliance. CVE-2026-137286 is another hard-coded credential that exposes sensitive data to read or change. The rest include unauthenticated API auth bypasses, insecure deserialisation, SSRF and command injection.

HPE found the flaws internally and says it is not aware of exploitation. No public exploit has been reported. Even so, hard-coded credentials tend to be found quickly once a patch can be compared with older builds, and this platform manages the network devices beneath it.

## Key flaws and actions

1. CVE-2026-137285: hard-coded SSH credentials (CVSS 10.0)
2. CVE-2026-137286: hard-coded credentials, data exposure (CVSS 10.0)
3. CVE-2026-137289: deserialisation auth bypass (CVSS 9.8)
4. Patch: upgrade to 2.5.8.13 now
5. Isolate: keep the CLI and web UI on a dedicated VLAN

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Flaw details | HIGH |
| Exploitation | NONE REPORTED |
| Public exploit | NONE SEEN |

Found internally by HPE.

## Business risk

Whoever controls the network-management plane can change device configurations, read sensitive data and reach adjacent hosts, so a single appliance becomes an infrastructure-wide incident.

## What to do now

- Upgrade HPE Central On-Premises to 2.5.8.13.
- Keep its CLI and web interfaces on a dedicated management VLAN.
- Block SSH to the appliance from user and internet segments.
- Review appliance logins and config changes since deployment.

## Sources

1. The Hacker News (2 Dec 2026): <https://thehackernews.com/2026/12/hpe-patches-two-100-rated-flaws-that.html>
2. cvefeed.io (1 Dec 2026): <https://cvefeed.io/vuln/detail/CVE-2026-137285>
