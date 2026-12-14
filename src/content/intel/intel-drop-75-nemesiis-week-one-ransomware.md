---
title: "Intel Drop 75 | NemesIIS week one: ransomware on servers that cannot be patched"
type: intel-drop
drop: 75
attack: [T1190, T1059.003, T1552.001, T1053.005, T1127.001, T1489, T1486]
risk: { likelihood: 5, impact: 4 }
tlp: CLEAR
summary: "NemesIIS (CVE-2026-142748) exploitation now spans about 3,400 servers in 3,000+ organisations. On 12 Dec, new ransomware hit unpatchable Windows Server 2012 R2 hosts."
date: 2026-12-13
---

Follow-up to [Intel Drop 71](/intel/intel-drop-71-nemesiis-iis-exploited-within-hours/). Exploitation of the .NET Framework/IIS flaw CVE-2026-142748 keeps growing: one responder now counts about 3,395 affected servers across about 3,066 organisations (12 Dec).

What is new:

- A ransomware strain first seen on 12 Dec uses scheduled tasks to run MSBuild as SYSTEM, compiles a .NET payload, stops SQL Server and MySQL, and adds ".sorry" to encrypted files. So far it has hit Windows Server 2012 R2, which has no fix.
- A separate crew deployed Weaxor ransomware on 22 servers at 21 organisations.
- Two vendors report the ARTEX agentic AI framework in many attacks; a third treats an "ARTEX" string as an operator label with no proven link. AI-assisted tooling is likely in part of this activity (moderate confidence).
- Stolen ASP.NET machine keys let attackers return after patching.

## Attack chain (ATT&CK, analyst-mapped)

1. One crafted GET injects code into an ASP.NET page (T1190)
2. w3wp.exe → cmd recon and machine-key theft (T1059.003, T1552.001)
3. A scheduled task runs MSBuild as SYSTEM and builds the payload (T1053.005, T1127.001)
4. Stops SQL Server/MySQL and encrypts files with ".sorry" (T1489, T1486)

## Risk

**20/25 CRITICAL** (likelihood 5 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Exploitation activity | HIGH |
| ARTEX AI framework link | MODERATE |
| Attribution | NONE NAMED |

## Business risk

Any internet-facing ASP.NET server can become a ransomware foothold. Legacy servers have no patch, and stolen keys outlive the fix.

## What to do now

- Apply the December .NET and out-of-band IIS updates, then restart.
- Isolate or retire internet-facing Windows Server 2012 R2.
- Investigate first, then rotate ASP.NET machine keys.
- Hunt for w3wp.exe spawning cmd or PowerShell, and new MSBuild scheduled tasks.

## Sources

1. Huntress (updated 12 Dec 2026): <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet>
2. Sophos (updated 11 Dec 2026): <https://sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys>
3. Acronis TRU (10 Dec 2026): <https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/>
4. Cybersecurity Dive (11 Dec 2026): <https://www.cybersecuritydive.com/news/microsoft-vulnerability-besieged-system-IIS/877080/>
