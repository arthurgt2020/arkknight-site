---
title: "Intel Drop 81 | Com extortion crew tied to the ARTEX AI framework"
type: intel-drop
drop: 81
actor: Inception (CL-CRI-1331)
attack: [T1566.004, T1595, T1657]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "Inception (CL-CRI-1331), a Com-affiliated extortion brand, likely used the ARTEX agentic framework: the first observed link between a Com crew and an AI offensive framework."
date: 2026-12-17
---

The ARTEX agentic offensive framework has a new user. Researchers assess with moderate-to-high confidence that Inception (CL-CRI-1331), a Com-affiliated extortion brand that surfaced in November, used ARTEX in its operations. It is described as the first observed link between a Com crew and an AI offensive framework.

Com crews usually win through people, not exploits. Inception still relies heavily on vishing and phishing pages that clone corporate login portals. ARTEX adds AI-driven reconnaissance of external systems and APIs, which widens the ways in. A briefly exposed ARTEX console on port 8787 and "api-recon" user-agent strings are the main leads so far. It is still unclear whether the crew ran ARTEX itself or bought access from a broker. Targets include healthcare, manufacturing, high-tech and retail.

## How the crew operates

1. Vishing and cloned logins: fake corporate login portals (T1566.004)
2. AI-run reconnaissance: the ARTEX "api-recon" skill against APIs (T1595)
3. Exposed ARTEX console: seen briefly on TCP port 8787
4. Data theft and extortion: healthcare, manufacturing, tech and retail (T1657)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| ARTEX link | MODERATE–HIGH |
| Who ran ARTEX | UNCLEAR |

## Business risk

A social-engineering crew with an AI recon engine can find exposed APIs faster and pair them with stolen logins, raising the chance of data theft and public extortion.

## What to do now

- Alert on "artex-recon" and "spa-api-recon" user agents in WAF, proxy and API gateway logs.
- Brief help desks on vishing and enforce phishing-resistant MFA.
- Inventory internet-facing APIs and remove unused endpoints.

## Sources

1. Unit 42 (15 Dec 2026): <https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt>
2. CyberScoop (16 Dec 2026): <https://cyberscoop.com/unit-42-com-extortion-group-inception-artex-ai-framework/>
