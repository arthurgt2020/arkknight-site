---
title: "Intel Drop 11 | Lazarus 'FlashHole' hides payloads behind post-quantum crypto"
type: intel-drop
drop: 11
actor: Lazarus
attack: [T1566.002, T1055, T1102, T1543.003, T1574.002, T1620]
risk: { likelihood: 2, impact: 4 }
tlp: CLEAR
summary: "Kaspersky reports a Lazarus-attributed campaign against South Korean firms: Korean security software abused to deliver in-memory backdoors, with private GitHub C2 and ML-KEM-1024 key exchange."
date: 2026-10-22
---

Kaspersky reports a Lazarus-attributed campaign against South Korean firms. A legitimate fsquirt.exe running under a trusted Korean security plug-in is injected with shellcode. Private GitHub repos serve as C2, and ML-KEM-1024 post-quantum key exchange protects payload delivery.

Companion hunt: [Hunt Drop 4](/hunting/hunt-drop-04-lazarus-flashhole/).

## Attack chain (ATT&CK)

1. Spear-phish to a tailored GitHub Pages lure (T1566.002)
2. CrossWeb EX service, then fsquirt.exe shellcode (T1055)
3. TechHub downloader: private GitHub C2 (T1102)
4. ImeBroker.exe service and mscoree.dll (T1543.003, T1574.002)
5. ML-KEM key exchange, then Cubridge in memory (T1620)

## Risk

**8/25 MEDIUM** (likelihood 2 × impact 4), for GCC organisations.

## Confidence

| Assessment | Confidence |
|---|---|
| Activity | HIGH |
| Lazarus attribution | MODERATE |

## What to do now

- Alert on security plug-ins spawning system binaries, and on unexpected GitHub or Dropbox API use.

## Sources

1. Kaspersky Securelist (21 Oct 2026): <https://securelist.com/lazarus-operation-flashhole/121541/>
2. BleepingComputer (21 Oct 2026): <https://www.bleepingcomputer.com/news/security/lazarus-hackers-use-post-quantum-cryptography-for-malware-delivery/>
