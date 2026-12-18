---
title: "Intel Drop 84 | Redis CI hijack exposes publishing secrets"
type: intel-drop
drop: 84
attack: [T1078, T1552, T1070]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "Two Redis engineers' GitHub accounts pushed secret-dumping workflows to nine repositories on 14 Dec. Publishing secrets were likely exposed; no malicious release has been found so far."
date: 2026-12-17
---

On 14 Dec, between 18:45 and 19:00 UTC, two Redis engineers' GitHub accounts were used against the company's CI. One account pushed 27 commits to nine repositories, including RediSearch, RedisJSON and RedisTimeSeries, adding a workflow named i27620-secret-audit on temporary branches that were deleted after each push.

The workflows read every repository secret. Some printed them as hex to public job logs, which bypasses GitHub's masking; others committed base64-encoded copies back to the branch. Exposed secrets may include AWS keys, GitHub App private keys and registry tokens. One environment could reach the key that signs Redis package indexes, but researchers found no sign of misuse and no malicious release so far. No actor has been named.

## Attack chain

1. Account takeover: two engineers' GitHub accounts (T1078)
2. Rogue workflow: i27620-secret-audit on temporary branches
3. Secret dump: hex-printed to job logs or committed back (T1552)
4. Cleanup: branches deleted, runs removed (T1070)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Account abuse | HIGH |
| Malicious release | NONE FOUND YET |

## Business risk

Stolen publishing credentials are a path to poisoned packages, images or Terraform providers installed automatically downstream.

## What to do now

- Pin Redis packages, images, Helm charts and providers to versions released before 14 Dec until rotation is confirmed.
- Flag anything installed or updated since 14 Dec.
- Protect CI environments with branch rules and reviewers; prefer OIDC over stored secrets.

## Sources

1. StepSecurity (16 Dec 2026): <https://stepsecurity.io/blog/redis-ci-account-compromise-timeline>
2. Aikido Security (16 Dec 2026): <https://www.aikido.dev/blog/redis-github-accounts-compromised>
3. GBHackers (16 Dec 2026): <https://gbhackers.com/redis-github-accounts-hacked/>
