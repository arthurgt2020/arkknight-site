---
title: "Intel Drop 69 | HashiCorp CI secrets stolen via hijacked bot accounts"
type: intel-drop
drop: 69
attack: [T1078, T1552, T1567.004, T1195.002]
risk: { likelihood: 3, impact: 5 }
tlp: CLEAR
summary: "Two HashiCorp bot accounts pushed secret-stealing workflows to 12 repositories on 5 Dec; release-signing keys and registry tokens were reportedly exposed. No tampered release seen yet."
date: 2026-12-08
---

On 5 December, two HashiCorp GitHub bot accounts pushed "probe" branches, pull requests and Go test files to 12 repositories, including Vault, Packer and the Terraform AWS, Azure and Google providers. The workflows dumped repository secrets and runner environments, some requested GitHub OIDC tokens, and sent the results to webhook endpoints and tunnels, or printed them Base64- or hex-encoded in public job logs to dodge secret masking. Exposed material reportedly includes release-signing keys, signing-service credentials, a Terraform Registry sync token, an Artifactory token, GitHub tokens and the Vercel token behind the developer site.

No malicious code reached default or release branches and no tampered release has been seen. How the bots were compromised is unknown, no actor is named, and HashiCorp had not commented as of 7 December. See [Intel Drop 74](/intel/intel-drop-74-hashicorp-confirms-breach-hcp-terraform/) for the follow-up.

## Attack chain (ATT&CK, analyst-mapped)

1. Bot accounts: two HashiCorp bots push probe-* branches and PRs (T1078)
2. Secret-dumping CI: workflows and Go tests dump secrets and OIDC tokens (T1552)
3. Exfiltration: webhooks, tunnel services and encoded public logs (T1567.004)
4. Release risk: signed malicious builds possible; none seen yet (T1195.002)

## Risk

**15/25 CRITICAL** (likelihood 3 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity (CI run logs, two analyses) | HIGH |
| Actor and entry point | UNKNOWN |

## Business risk

Infrastructure-as-code and secrets tooling sit at the heart of cloud estates. A validly signed malicious release could reach every pipeline that auto-upgrades.

## What to do now

- Pin Terraform providers, Vault and Consul, and commit .terraform.lock.hcl.
- Pause Dependabot, Renovate and "latest" upgrades for HashiCorp components.
- Accept new releases only with a matching tag, changelog and announcement.
- Rotate secrets your pipelines share with HashiCorp projects.

## Sources

1. Aikido (7 Dec 2026): <https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk>
2. BleepingComputer (7 Dec 2026): <https://bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software>
3. Corgea (7 Dec 2026): <https://corgea.com/research/hashicorp-ci-bot-accounts-release-signing-secrets-theft-december-2026>
