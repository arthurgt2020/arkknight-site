---
title: "Intel Drop 89 | Ivanti cloud ITSM integration secrets abused to reach Microsoft 365"
type: intel-drop
drop: 89
actor: Storm-3429
attack: [T1078.004, T1087.004, T1114.002, T1098.001]
risk: { likelihood: 4, impact: 4 }
tlp: CLEAR
summary: "Attackers used the application credentials behind Ivanti cloud ITSM integrations to query Microsoft Graph and search mailboxes. Ivanti suspended the cloud service on 21 December."
date: 2026-12-22
---

Ivanti took its cloud-hosted ITSM service offline on 21 Dec after attackers used the application credentials behind its integrations. These are Entra service principals, not employee accounts, so no user sign-in or MFA prompt was involved.

Microsoft tracks the activity as Storm-3429. It says the actors used the credentials to call Microsoft Graph, search mailboxes and set up persistent access, and assesses the operation as AI-assisted through an agentic offensive framework. Ivanti names ARTEX among the tools, says only a handful of organisations may have had data affected, and has no evidence of a zero-day. Suspicious activity started on 17 Dec; sign-ins came from hosting in Hong Kong, China and Singapore. How the credentials were first obtained is not yet known.

Companion hunt: [Hunt Drop 32](/hunting/hunt-drop-32-valid-secret-wrong-network-hunting-storm/).

## What the attackers did

1. Used Ivanti integration credentials: Entra service principals, no user logins (T1078.004)
2. Queried Microsoft Graph: directory and mailboxes (T1087.004, T1114.002)
3. Set up persistent access: check for added app credentials (T1098.001)
4. Signed in via hosting in Hong Kong, China and Singapore

## Risk

**16/25 CRITICAL** (likelihood 4 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| AI framework use | MODERATE |
| Actor identity | LOW (tracking name only) |

## Business risk

An IT service desk integration can read mail, directory data and other connected systems. If its secret leaks, the attacker inherits that access across the tenant, quietly.

## What to do now

- Rotate every credential Ivanti lists, starting with email, collaboration and identity secrets.
- Review Entra service principal sign-ins for Ivanti apps since 17 Dec, against Ivanti's published IPs.
- Check audit logs for app credentials added without approval: rotating the old secret does not remove them.
- Trim integration permissions before reconnecting.

## Sources

1. Cyber Security News (22 Dec 2026): <https://cybersecuritynews.com/ivanti-cloud-itsm-security-incident/>
2. The Hacker News (22 Dec 2026): <https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html>
3. Nomios (21 Dec 2026): <https://www.nomios.co.uk/news-blog/ivanti-itsm-incident-nomios-soc-findings-guidance/>
