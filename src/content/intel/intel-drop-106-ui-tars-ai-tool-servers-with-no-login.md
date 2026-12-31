---
title: "Intel Drop 106 | UI-TARS: AI tool servers with no login"
type: intel-drop
drop: 106
attack: [T1190, T1059]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "CVE-2026-81735 (CVSS 10.0) in ByteDance's UI-TARS MCP servers lets anyone who can reach the port run commands."
date: 2026-12-31
---

CVE-2026-81735 scores CVSS 10.0. It affects MCP servers from ByteDance's UI-TARS desktop project, which let AI agents run commands and handle files.

In HTTP mode, older versions listen on every network interface and don't ask for credentials. Anyone who can reach the port can run commands as the user who started the server.

The fix sat on GitHub from July and only reached npm on 30 December, in 1.2.30 of the packages and 1.2.5 of mcp-http-server. By then sensors had already seen exploitation attempts. No victims or actor have been named.

Upgrading isn't the end of it. The new versions listen on localhost by default but still don't ask for a login, and researchers say the filesystem server can still be tricked into reading and writing outside its allowed folder.

## What happened

1. Reach the port: older versions listen on every network interface (T1190)
2. Run commands as the user who started the server (T1059)
3. Fixed on npm, 30 December: 1.2.30 and 1.2.5 default to localhost, still no login
4. Still open: the filesystem server can be led outside its folder

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Flaw and fix | HIGH |
| Attack scale | LOW |

## Business risk

These servers often sit on developer machines, next to SSH keys and cloud tokens. One exposed port could turn an AI experiment into a way into production.

## What to do now

- Remove the filesystem server. No version fixes the escape.
- If you must keep the command or browser server, use 1.2.30 over stdio only.
- Check node processes listening on all interfaces, and any shells they started.
- If a server was reachable, treat the host as compromised and rotate its secrets.

## Sources

1. StepSecurity (30 Dec 2026): <https://www.stepsecurity.io/blog/bytedance-ui-tars-cve-2026-81735-filesystem-server-escape>
2. IPCrime (30 Dec 2026): <https://www.ipcrime.com/2026/12/30/ui-tars-npm-fix-cve-2026-81735-bytedance-december-2026/>
3. Pluto Security (28 Dec 2026): <https://pluto.security/blog/cvss-10-in-bytedance/>
4. VulnCheck (27 Aug 2026): <https://www.vulncheck.com/advisories/ui-tars-desktop-agent-infra-mcp-servers-bind-every-interface-without-authentication-exposing-arbitrary-command-execution>
