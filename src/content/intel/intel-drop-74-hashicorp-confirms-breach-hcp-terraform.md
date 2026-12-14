---
title: "Intel Drop 74 | Follow-up: HashiCorp confirms breach, suspends HCP Terraform"
type: intel-drop
drop: 74
attack: []
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "After last week's CI compromise, HashiCorp confirmed unauthorised access to HCP Terraform and suspended the service. Impact on user data is unconfirmed; self-managed products are not affected."
date: 2026-12-10
---

This is a follow-up to [Intel Drop 69](/intel/intel-drop-69-hashicorp-ci-secrets-bot-accounts/). On 9 December HashiCorp updated its security bulletin to report unauthorised access to HCP Terraform, its hosted infrastructure-automation service formerly called Terraform Cloud, and suspended the service to contain it. No restoration date has been given. The investigation began after malicious activity was found in HashiCorp's CI systems on 5 December.

HashiCorp says it has found no evidence that its Signore1 release-signing key was compromised. It has verified official releases and its main cloud providers as authentic, and says self-managed Vault and Terraform are not affected. It has not said whether user data was accessed, how attackers got in, or whether this is linked to the CI incident.

## Timeline

1. 5 December: malicious activity found in HashiCorp CI systems
2. 7 December: security bulletin issued; new releases restricted
3. 8 December: no evidence the Signore1 signing key was taken
4. 9 December: unauthorised access to HCP Terraform; service suspended

Still unconfirmed: impact on user data, and the link to the CI incident.

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Breach (vendor-confirmed) | HIGH |
| Entry vector | UNKNOWN |

## Business risk

HCP Terraform workspaces often hold cloud credentials and state files that describe whole environments. Until scope is known, treat secrets stored there as potentially exposed. The outage also halts pipelines that depend on it.

## What to do now

- Inventory HCP Terraform workspaces, variables and connected cloud credentials.
- Review activity logs for HashiCorp's published indicators.
- Pin providers with lock files and pause automated HashiCorp upgrades.
- Prepare to rotate cloud credentials as soon as HashiCorp confirms scope.

## Sources

1. HashiCorp HCSEC-2026-64 (updated 9 Dec 2026): <https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems/78844>
2. Cyber Security News (10 Dec 2026): <https://cybersecuritynews.com/hashicorp-hcp-terraform-cloud/>
3. BleepingComputer, background (7 Dec 2026): <https://bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software>
