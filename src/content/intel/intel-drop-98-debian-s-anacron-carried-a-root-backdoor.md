---
title: "Intel Drop 98 | Debian's anacron carried a root backdoor for a year"
type: intel-drop
drop: 98
attack: [T1195.002]
risk: { likelihood: 2, impact: 5 }
tlp: CLEAR
summary: "CVE-2026-159651: a hidden function in anacron 2.3-46 to 2.3-53 could run one specific payload as root. Ubuntu 26.10 and Kali shipped it."
date: 2026-12-27
---

Anacron runs scheduled jobs on Linux machines that aren't always switched on. In December 2025 a change presented as a bug fix added a hidden function to Debian's package. It runs one specific 4 KB payload as root if the file's hash matches a value buried in the code.

The flaw is tracked as CVE-2026-159651 and affects versions 2.3-46 to 2.3-53. Ubuntu 26.10 desktops had it by default, and Kali rolling shipped it too. Debian 12 and 13 and Ubuntu LTS releases aren't affected.

Nobody's recovered the payload. We also don't know who planted the code or why. No exploitation has been reported, though that doesn't prove it was never used.

## Timeline

1. December 2025: hidden code added, presented as a bug fix in Debian's package (T1195.002)
2. October 2026: ships in Ubuntu 26.10 desktop images by default. Kali rolling had it too
3. 23 to 24 December 2026: found and removed. One hidden 4 KB payload could run as root
4. Not affected: Debian 12 and 13, Ubuntu 24.04 LTS and 26.04 LTS

## Risk

**10/25 HIGH** (likelihood 2 × impact 5).

## Confidence

| Assessment | Confidence |
|---|---|
| Backdoor is real | HIGH |
| Who did it, or if it was used | UNKNOWN |

## Business risk

Most production servers run stable or LTS releases, so exposure is narrow. The worry is developer and security team machines, which tend to run newer builds and hold keys to everything else.

## What to do now

- Run "apt-cache policy anacron" across Debian-based machines.
- Update to 2.3-53.1 on Debian testing and Kali, or 2.3-50ubuntu1.1 on Ubuntu 26.10.
- Read the full version string, because Ubuntu's fixed build sits inside the affected range.
- Review affected hosts where untrusted users or software could write to /tmp.

## Sources

1. oss-security (24 Dec 2026): <https://www.openwall.com/lists/oss-security/2026/12/24/12>
2. oss-security, Apiiro follow-up (24 Dec 2026): <https://www.openwall.com/lists/oss-security/2026/12/24/24>
3. Tenable (25 Dec 2026): <https://www.tenable.com/blog/cve-2026-159651-frequently-asked-questions-about-the-anacron-supply-chain-backdoor>
4. Ubuntu (25 Dec 2026): <https://ubuntu.com/security/notices/USN-9926-1>
5. Debian (tracker, live page): <https://security-tracker.debian.org/tracker/CVE-2026-159651>
