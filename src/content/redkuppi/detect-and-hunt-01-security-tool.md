---
episode: 5
series: Detect & Hunt
seriesNo: 1
title: The security tool was the way in
summary: "You buy a security tool to keep attackers out. This time, it's how they got in. And patched doesn't always mean clean."
publishDate: 2026-12-29
instagram: https://www.instagram.com/reel/Dhjv0vvndkS/
tiktok: https://www.tiktok.com/@redkuppi/video/7724578742533737734
tags: [ThreatHunting, Trellix, PatchManagement, BlueTeam]
---

## What happened

Attackers used flaws in Trellix HX at a small number of organisations. Three flaws have been fixed, and the worst one, CVE-2026-13403, scores 10 out of 10. On 30 December, CISA listed all three as exploited.

## Our take

The fix closes the door. It doesn't tell you who already walked in.

## What to do once you've patched

1. Run "show images hotfix" and make sure you're on a fixed build
2. Ask whether the system was open to the internet before the fix
3. Limit SSH, port 3000 and the web console to addresses you trust
4. Ask the vendor for its attack signs, then hunt back to early December

Read more: [Intel Drop 108](/intel/intel-drop-108-trellix-hx-three-exploited-flaws-in-the/) covers the three flaws in detail.
