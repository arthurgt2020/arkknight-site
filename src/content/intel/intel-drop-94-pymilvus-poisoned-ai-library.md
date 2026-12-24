---
title: "Intel Drop 94 | A poisoned AI library, published by the project's own pipeline"
type: intel-drop
drop: 94
attack: [T1078, T1195.002, T1552.001]
risk: { likelihood: 2, impact: 4 }
tlp: CLEAR
summary: "PyMilvus 3.0.6 was live on PyPI for about 30 minutes on 22 December with a credential stealer inside. A bug stopped it sending data."
date: 2026-12-24
---

On 22 December, PyMilvus 3.0.6 appeared on PyPI with a credential stealer inside. PyMilvus is the official Python client for the Milvus vector database, widely used in AI infrastructure.

The attacker did not fake a package. They misused the project's own automation account to push code, then let the genuine release workflow publish it. The stealer runs on import and looks for cloud, Kubernetes, Git and shell-history secrets, plus credentials for AI coding tools.

It was live for about 30 minutes. A coding error made it crash before it sent any data, and testing showed a corrected version would have worked. Copies also reached public mirrors, so removal from PyPI does not clear every cache.

## Attack chain

1. Project bot account misused: code pushed straight to the main branch (T1078)
2. Genuine workflow published malicious 3.0.6 to PyPI (T1195.002)
3. Stealer runs on import and looks for cloud, Git, Kubernetes and AI-tool secrets (T1552.001)
4. Crashed before sending data: a corrected version would have worked

## Risk

**8/25 MEDIUM** (likelihood 2 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Actor | UNKNOWN |

## Business risk

AI projects often sit outside normal software controls while holding powerful cloud keys. The attack failed because of a bug, not because of a control.

## What to do now

- Search lockfiles, images, caches and internal mirrors for 3.0.6 and 3.1.0rc122.
- Move to 3.0.7 and rebuild affected images.
- Rotate secrets on any host that imported the bad version.
- Require human approval before any automation account can publish a release.

## Sources

1. PyMilvus release notes (23 Dec 2026): <https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7>
2. StepSecurity (22 Dec 2026): <https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer>
3. JFrog (22 Dec 2026): <https://research.jfrog.com/post/pymilvus-pypi-compromise/>
4. Snyk (22 Dec 2026): <https://snyk.io/blog/pymilvus-pypi-compromise-credential-stealer/>
5. The Hacker News (22 Dec 2026): <https://thehackernews.com/2026/12/hackers-abuse-pymilvus-release-pipeline.html>
6. Cloud Security Alliance (23 Dec 2026): <https://labs.cloudsecurityalliance.org/research/csa-research-note-pymilvus-release-pipeline-compromise-20261/>
