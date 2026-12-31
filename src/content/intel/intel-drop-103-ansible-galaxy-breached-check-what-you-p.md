---
title: "Intel Drop 103 | Ansible Galaxy breached: check what you pulled"
type: intel-drop
drop: 103
attack: [T1059.006, T1552, T1528]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "Attackers ran code inside the public Ansible registry on 7 December, going after users' GitHub tokens. Token theft is not confirmed."
date: 2026-12-29
---

Ansible Galaxy is the public registry many teams use for automation code. On 7 December, attackers made 14 uploads built to run on Galaxy's own servers. The site went offline on 26 December, and the project confirmed a security incident two days later.

The trick was simple. Galaxy's import worker ran a documentation tool on every upload, and that tool loaded the attackers' Python. The payloads went for environment variables, cloud credentials and Kubernetes service tokens. The last one queried the database for users' GitHub OAuth tokens and the admin password hash, then printed the results in an import error message.

Two things aren't known: if any tokens were actually taken, and if any published collection was changed. A review of 1,026 versions published since 7 December found mostly ordinary maintenance, but nine replaced versions couldn't be recovered for checking. Nobody has been named.

## Attack chain

1. 14 uploads from one namespace, built to run on the registry's own import worker
2. Python runs on the server: a documentation tool loads the uploaded files (T1059.006)
3. Secrets targeted: environment variables, cloud and Kubernetes credentials (T1552)
4. User tokens queried: GitHub OAuth tokens and the admin password hash (T1528)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Breach | HIGH |
| Token theft, altered collections | NOT CONFIRMED |
| Actor | NOT IDENTIFIED |

## Business risk

Ansible often runs with admin rights across servers and network devices. If you've pulled one bad collection, it could reach all of them.

## What to do now

- List every collection downloaded since 7 December, including CI jobs and re-downloads of pinned versions.
- Revoke "Ansible Galaxy" in GitHub's authorised OAuth apps and rotate Galaxy API tokens.
- Keep your caches and mirrors as evidence. Compare them with git tags.
- Running your own Galaxy server? Set run_ansible_doc = False.

## Sources

1. StepSecurity (28 Dec 2026): <https://www.stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure>
2. The Hacker News (29 Dec 2026): <https://thehackernews.com/2026/12/hackers-breached-ansible-galaxy-and.html>
3. Lava Security (28 Dec 2026): <https://lava.security/blog/ansible-galaxy-compromise>
4. Ansible Community forum (26 Dec 2026, updated 28 Dec): <https://forum.ansible.com/t/galaxy-ansible-com-currently-down/47041>
