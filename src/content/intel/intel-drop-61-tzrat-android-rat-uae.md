---
title: "Intel Drop 61 | TZRat: Android RAT posing as Chrome, seen in the UAE"
type: intel-drop
drop: 61
attack: [T1453, T1626, T1513, T1417.001, T1437.001]
risk: { likelihood: 3, impact: 4 }
tlp: CLEAR
summary: "A RAT posing as Chrome abuses Accessibility, self-pairs over ADB and silently streams the screen. Seen in the UAE and Romania, September to October 2026."
date: 2026-12-03
---

A newly documented Android RAT, TZRat, was seen on devices in the UAE and Romania between late September and early October 2026. It poses as the Chrome app and asks for Accessibility access. Behind a fake loading screen it turns on developer options and wireless debugging, reads the pairing code off the screen and pairs with itself over ADB. That shell-level access lets it stream the screen silently via scrcpy, with no consent prompt or status-bar icon, and re-enable its own permissions if a user removes them.

It supports over 100 commands, including keylogging, lock-screen PIN capture, camera, microphone, SMS and location theft, and factory reset. C2 runs over WebSocket, with ADB kept listening on port 5555. Researchers assess with medium confidence that the operator is Chinese-speaking. AI-guided screen navigation is suspected but unconfirmed. The app was not on Google Play, and how it spreads is unknown.

## Infection chain (ATT&CK Mobile, analyst-mapped)

1. Fake Chrome app demands Accessibility (T1453)
2. Turns on wireless debugging and self-pairs over ADB (T1626)
3. Silent screen streaming via scrcpy (T1513)
4. Keylogging and lock-screen PIN capture (T1417.001)
5. WebSocket C2, with ADB kept on port 5555 (T1437.001)

## Risk

**12/25 HIGH** (likelihood 3 × impact 4).

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Chinese-speaking operator | MEDIUM |
| AI-guided navigation | UNCONFIRMED |

Not seen on Google Play.

## Business risk

A single infected phone exposes MFA codes, chats, banking apps and anything said near the device.

## What to do now

- Block sideloaded apps on managed Android devices.
- Flag devices with developer options or wireless debugging enabled.
- Review apps holding Accessibility or device-admin rights.
- Hunt the published C2 domains in DNS logs.

## Sources

1. ESET (1 Dec 2026): <https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens/>
2. The Hacker News (2 Dec 2026): <https://thehackernews.com/2026/12/new-tzrat-android-malware-silently.html>
