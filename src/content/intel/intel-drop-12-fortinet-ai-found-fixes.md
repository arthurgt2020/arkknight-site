---
title: "Intel Drop 12 | Fortinet ships AI-found critical fixes: patch before the diffing race"
type: intel-drop
drop: 12
attack: []
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "Fortinet shipped critical and high-severity fixes for FortiOS, FortiManager and FortiAnalyzer, found through AI-assisted testing. Advisories follow on 10 November."
date: 2026-10-22
---

Fortinet shipped critical and high-severity fixes for FortiOS, FortiManager and FortiAnalyzer, found through AI-assisted testing. Advisories follow on 10 November. With fixed builds public, patch diffing can begin.

## Fixed versions and defender actions

1. FortiOS: 8.0.2, 7.6.8, 7.4.13, 7.2.14
2. FortiManager: 8.0.2, 7.6.8, 7.4.12, 7.2.13
3. FortiAnalyzer: 8.0.2, 7.6.8, 7.4.12, 7.2.13
4. Interim: admin HTTPS/SSH from trusted IPs only
5. Hunt: watch admin logins and config changes

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5), for unpatched, internet-facing devices.

## Confidence

| Assessment | Confidence |
|---|---|
| Fixes and versions | HIGH |
| Exploitation forecast | LOW |

## What to do now

- Upgrade internet-facing Fortinet devices first, and limit admin access to trusted IPs.

## Sources

1. Fortinet (21 Oct 2026): <https://www.fortinet.com/uk/blog/ciso-collective/fortinet-releases-security-hardening-release-for-multiple-products>
2. SecurityOnline (22 Oct 2026): <https://securityonline.info/fortinet-security-updates-fortios-ai-flaws/>
