---
title: "Intel Drop 55 | SAP confirms incident in development infrastructure"
type: intel-drop
drop: 55
attack: [T1550.001, T1213.003]
risk: { likelihood: 3, impact: 3 }
tlp: CLEAR
summary: "Press reports say attackers used stolen SAP employee tokens to copy and alter code on GitHub. SAP confirmed an incident in its development infrastructure."
date: 2026-11-29
---

Press reports say attackers used stolen employee tokens to copy and alter code on GitHub. SAP confirmed an incident in its development infrastructure and says it has found no evidence that business data held in its cloud services was accessed. Reported AI assistance is unconfirmed.

## What is reported (ATT&CK, analyst-mapped)

1. Employee auth tokens obtained; method not disclosed
2. Tokens used to copy and alter code on GitHub (T1550.001, T1213.003)
3. Signing keys replaced, GitHub access limited
4. No evidence of access to hosted business data, per SAP

## Risk

**9/25 MEDIUM** (likelihood 3 × impact 3).

## Confidence

| Assessment | Confidence |
|---|---|
| Incident occurred | HIGH |
| Token and GitHub detail | MODERATE |
| AI involvement | LOW |

## Business risk

Stolen developer tokens turn source code into supply-chain risk: altered code or signing material can reach every downstream user of a vendor's software.

## What to do now

- Review GitHub token scope, expiry and audit logs; rotate long-lived tokens

## Sources

1. SecurityWeek (27 Nov 2026): <https://www.securityweek.com/sap-confirms-cyberattack-source-code-reportedly-compromised/>
2. Security Affairs (27 Nov 2026): <https://securityaffairs.com/204121/data-breach/sap-security-incident-stolen-tokens-raise-supply-chain-concerns.html>
