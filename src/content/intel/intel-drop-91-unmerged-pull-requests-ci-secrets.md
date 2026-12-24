---
title: "Intel Drop 91 | Unmerged pull requests ran attacker code inside CI builds"
type: intel-drop
drop: 91
attack: [T1552.001, T1552.005, T1567]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "34 pull requests from two throwaway accounts ran attacker code in CI and preview builds of projects including Gemini CLI. Secret theft is unconfirmed."
date: 2026-12-22
---

Between 18 and 20 Dec, two throwaway GitHub accounts opened 34 pull requests against open-source projects, including Gemini CLI, Genesis, Supabase, tRPC, Chakra UI and nodejs.org. Each looked like a routine fix but changed one build or install command. Nobody merged them. The projects' own automation ran the code anyway.

In Gemini CLI, a chained workflow checked out the fork's code with a model API key in scope. Elsewhere, preview builds on hosting platforms executed the payload. Later versions read environment variables, credential files, build process memory and cloud metadata, then uploaded the results encrypted to ntfy.sh or webhook.site. Because only the attacker holds the key, no secret theft is confirmed, and several maintainers have not responded publicly.

## Attack chain

1. Pull request changes one build or install command and looks like a routine fix
2. Chained CI or preview build runs it with secrets in scope
3. Reads environment variables, files, memory and cloud metadata (T1552.001, T1552.005)
4. Encrypted upload to ntfy.sh or webhook.site (T1567)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Secrets stolen | LOW (unconfirmed) |

## Business risk

CI and preview builds often hold cloud, signing and AI keys. An outside contributor should never reach them, yet here no merge or approval was needed.

## What to do now

- Find chained or privileged workflows that run fork code while secrets are in scope.
- Require approval before fork pull requests trigger preview builds.
- Alert on build hosts contacting ntfy.sh, webhook.site or cloud metadata endpoints.
- Rotate secrets that fork builds could see on 18–20 Dec.

## Sources

1. SafeDep (19 Dec 2026): <https://safedep.io/blog/fork-pull-request-secret-theft-gemini-cli-supabase>
2. SafeDep (20 Dec 2026): <https://safedep.io/blog/fork-pull-request-attack-returns-trpc-chakra-ui-genesis>
3. StepSecurity (20 Dec 2026): <https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack>
4. OX Security (19 Dec 2026): <https://www.ox.security/blog/fork-pull-requests-build-secrets-aws-credentials/>
5. The Hacker News (21 Dec 2026): <https://thehackernews.com/2026/12/attackers-run-malicious-code-in-gemini.html>
