---
title: "Intel Drop 105 | 94 NetScaler sessions in eight seconds"
type: intel-drop
drop: 105
attack: [T1595.002, T1190, T1133]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "CVE-2026-19490, patched in August, was used at scale on 24 December: one operator pulled 94 NetScaler sessions without a login."
date: 2026-12-31
---

On 24 December an unknown operator scanned 9,337 NetScaler endpoints in 69 countries for CVE-2026-19490, an authentication bypass patched in August. 98 looked vulnerable. 94 of those handed over a valid session in a run of about eight seconds.

Secondary reporting lists the UAE among the places where vulnerable gateways sit. The operator's files don't suggest victims were picked by country.

On six gateways the operator also tried to plant a root payload through CVE-2026-88771. It failed a syntax check, and there's no evidence of root access or data theft. Researchers assess with medium confidence that an AI agent did part of the work. Nobody has been named.

## Attack chain

1. Scan: 9,337 endpoints in 69 countries checked in one run (T1595.002)
2. Bypass the login: 98 looked vulnerable, 94 returned a session (T1190)
3. Use the session: 81 sessions reached a StoreFront page (T1133)
4. Try for root: payload tried on six gateways. It failed a syntax check

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | MODERATE |
| AI agent role | MODERATE |

## Business risk

A stolen gateway session looks like a normal remote user. If you patched late and left sessions running, you may have closed the door with someone inside.

## What to do now

- Move to 14.1-73.64 or 13.1-64.43 or later. Versions 12.1 and 13.0 have no fix.
- End all active sessions once you've upgraded.
- Look for unexplained nsppe restarts on 24 December and anonymous clientless VPN sessions.
- Found something odd? Keep the evidence before you rebuild, then rotate credentials, keys and certificates.

## Sources

1. SOCRadar (29 Dec 2026): <https://socradar.io/blog/cve-2026-19490-netscaler-mass-exploitation/>
2. The Hacker News (30 Dec 2026): <https://thehackernews.com/2026/12/hacker-exploits-critical-citrix.html>
3. Citrix (19 Aug 2026): <https://support.citrix.com/external/article/CTX696939/netscaler-adc-and-netscaler-gateway-secu.html>
4. Previdian (updated 30 Dec 2026): <https://previdian.com/CVE-2026-19490>
