---
title: "Intel Drop 107 | RPG Stealer: a fake Chrome updater for Mac"
type: intel-drop
drop: 107
attack: [T1204.004, T1543.001, T1555, T1539]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "One pasted Terminal command installs a macOS stealer with remote control, posing as a Chrome updater."
date: 2026-12-31
---

A new macOS stealer starts with a web lure that asks the user to paste a curl command into Terminal. Files fetched that way aren't quarantined, so Gatekeeper never checks them. The loader also carried a valid Apple Developer ID, which Apple has since revoked.

It installs two apps. One poses as a Chrome updater, and the other restarts it if it stops. Then it goes after browser passwords and cookies, the keychain, crypto wallets, SSH keys, cloud credentials and logins for AI coding tools including Claude Code, Codex, Gemini, Cursor and GitHub Copilot.

The operator can also open hidden browser sessions with the victim's own cookies. The control panel is in Russian, but no group has been named and no confirmed victims were reported.

## Attack chain

1. Paste and run: a web lure asks for a curl command in Terminal (T1204.004)
2. Stay on the Mac: a LaunchAgent plus a second app that restarts the first (T1543.001)
3. Steal browser logins, keychain, wallets, SSH and AI tool logins (T1555)
4. Reuse sessions: a hidden browser runs with the victim's own cookies (T1539)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Malware analysis | HIGH |
| Who is behind it | LOW |

## Business risk

A developer's Mac can hold the keys to source code and cloud accounts. Hidden sessions reuse your logged-in cookies, so a password reset alone isn't enough.

## What to do now

- Warn Mac users: don't paste Terminal commands from a web page.
- Hunt for the LaunchAgent com.apple.systemservices.launcher.
- Block the published C2 address and port.
- If you find an infected Mac, revoke its sessions and replace developer credentials from a clean device.

## Sources

1. Jamf Threat Labs (29 Dec 2026): <https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/>
2. The Hacker News (30 Dec 2026): <https://thehackernews.com/2026/12/new-macos-rpg-stealer-poses-as-chrome.html>
3. Hackread (31 Dec 2026): <https://hackread.com/new-rpg-stealer-mac-malware-google-chrome-updates/>
