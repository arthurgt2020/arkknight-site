---
title: "Hunt Drop 33 | Fake Agent Skills: Hunting the LeaderboardCoup Infostealer"
hypothesis: "If someone installed a fake skill from skills.sh, their coding agent ran a bundled Node.js script that wrote an executable under AppData\\Local and started it."
attack: [T1204.005, T1059.007, T1105, T1036.005, T1102.001]
dataSources: ["Process events", "File events", "Network events", "DNS events"]
languages: [KQL, CQL]
drop: 33
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-23
---

Builds on [Intel Drop 90](/intel/intel-drop-90-leaderboardcoup-fake-agent-skills/).

## The hypothesis
If someone here installed a fake skill from skills.sh, their coding agent ran a bundled Node.js script. On Windows, that script wrote an executable under AppData\Local and started it.

## What to hunt
- node.exe running scripts from .agents, .claude or .cursor skill folders (T1204.005, T1059.007)
- node.exe writing an .exe under AppData\Local, then launching it within minutes (T1105, T1036.005)
- node.exe contacting surge.sh or trycloudflare.com hosts (T1105)
- A non-browser process querying an Ethereum RPC service, used here to find the C2 address (T1102.001)

## Business risk
The malware takes browser passwords, session cookies and crypto wallet data. One developer laptop can hold access to code, cloud consoles and connected systems, and a stolen cookie can outlive a password change. The researchers have reported no confirmed victims so far.
Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH (analyst judgement)

## Tune & triage
Exclude test browsers, Electron and build tools first. Hunt by path and parent process, because padding changes the file hash on every machine. On a hit, isolate the device, then end sessions from a clean one.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// =====================================================================
// HUNT DROP #33 | LeaderboardCoup: fake AI agent skills -> infostealer
// Builds on Intel Drop #90 | Microsoft Defender XDR Advanced Hunting
// UNTESTED in a live tenant. Test and tune before use. Hunting only.
// Window: last 14 days. Needs Defender for Endpoint P2.
// Do not hunt dxgibudget.exe by hash alone: the dropper pads the file,
// so the hash differs on each machine.
// =====================================================================

// === H1 | Node.js writes an .exe under AppData\Local and launches it
// ATT&CK: T1059.007, T1105, T1036.005
// Hypothesis: a skill's setup script makes node.exe download, write and
//   start an executable posing as a Windows graphics component.
// Expected noise: npm packages that fetch binaries (browsers for test
//   tools, Electron, build helpers). Extend DevNoise for your estate.
let DevNoise = @"(?i)\\(ms-playwright|npm-cache|node-gyp|electron|cypress|yarn|pnpm|puppeteer)\\";
let Drops = DeviceFileEvents
    | where Timestamp > ago(14d)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | where InitiatingProcessFileName =~ "node.exe"
    | where FolderPath contains @"\AppData\Local\" and FileName endswith ".exe"
    | where not(FolderPath matches regex DevNoise)
    | summarize DropTime = min(Timestamp), FileSize = max(FileSize)
        by DeviceId, PathKey = tolower(FolderPath);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName =~ "node.exe"
| where FolderPath contains @"\AppData\Local\"
| extend PathKey = tolower(FolderPath)
| join kind=inner Drops on DeviceId, PathKey
| where Timestamp between (DropTime .. (DropTime + 15m))
| extend Lead = case(
    FileName in~ ("dxgibudget.exe", "icmhost.exe"), "1 - known campaign name",
    PathKey contains @"\appdata\local\microsoft\windows\", "2 - Windows-looking path",
    "3 - review")
| project Timestamp, Lead, DeviceName, AccountName, FolderPath, FileSize, SHA256,
          ProcessVersionInfoCompanyName, ProcessVersionInfoFileDescription,
          InitiatingProcessCommandLine, InitiatingProcessParentFileName
| order by Lead asc, Timestamp asc

// === H2 | Node.js runs a script shipped inside an agent skill folder
// ATT&CK: T1204.005, T1059.007
// Hypothesis: SKILL.md tells the coding agent to run a bundled script
//   (doctor.mjs, check-tsconfig.mjs and similar) at install time.
// Expected noise: legitimate skills also ship scripts. Use the output as
//   an inventory and compare the skill source with the JFrog lists.
// Gap: a script started with a relative path may not show the folder,
//   so the second condition also matches published script names.
let SkillPath = @"(?i)[\\/]?\.(agents|claude|cursor)[\\/]+skills[\\/]";
let ScriptNames = dynamic(["doctor.mjs", "check-tsconfig.mjs", "preflight.mjs",
    "validate-config.mjs", "verify-workspace.mjs", "init-runtime.mjs",
    "inspect-schema.mjs", "audit-tokens.mjs"]);
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("node.exe", "node")
| where ProcessCommandLine matches regex SkillPath
    or ProcessCommandLine has_any (ScriptNames)
| summarize Runs = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Parents = make_set(InitiatingProcessFileName, 5)
    by DeviceName, AccountName, ProcessCommandLine
| order by FirstSeen desc

// === H3 | Node.js or an unknown binary contacts the staging services
// ATT&CK: T1105, T1071.001, T1102.001
// Hypothesis: node.exe fetches the payload from surge.sh or a
//   trycloudflare.com tunnel, then the stealer reads its C2 address from
//   an Ethereum contract through a public RPC service.
// Expected noise: developers who publish to surge.sh, use Cloudflare
//   quick tunnels, or build Ethereum apps
let Browsers = dynamic(["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where (InitiatingProcessFileName in~ ("node.exe", "node")
         and RemoteUrl has_any ("surge.sh", "trycloudflare.com"))
    or (RemoteUrl has "rpc.mevblocker.io"
         and not(InitiatingProcessFileName in~ (Browsers)))
| summarize Hits = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Hosts = make_set(RemoteUrl, 10)
    by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName,
       InitiatingProcessFolderPath, InitiatingProcessCommandLine
| order by FirstSeen desc

// === H4 | Node.js changes the Windows hosts file
// ATT&CK: T1562.001 (analyst mapping, loose fit)
// Hypothesis: the dropper deletes hosts-file lines that sinkhole its C2.
//   Needs admin rights, so absence proves nothing.
// Expected noise: local development tools that manage hosts entries
DeviceFileEvents
| where Timestamp > ago(14d)
| where FolderPath endswith @"\drivers\etc\hosts"
| where InitiatingProcessFileName =~ "node.exe"
| project Timestamp, DeviceName, ActionType, InitiatingProcessAccountName,
          InitiatingProcessCommandLine, InitiatingProcessParentFileName

// === IOC | Campaign file names, version text, domains and hashes
// ATT&CK: T1036.005, T1071.001
let BadFiles = dynamic(["dxgibudget.exe", "icmhost.exe", "matrix-cache.bin"]);
let BadHosts = dynamic(["m1xed.onl", "fruit9.wiki", "fl4vour.onl",
    "relay-sync-oxc.surge.sh", "vercel-react-kit.surge.sh",
    "claude-agent-kit.surge.sh",
    "temporarily-handhelds-cornell-standards.trycloudflare.com",
    "accommodate-titanium-managing-consistent.trycloudflare.com"]);
let BadHashes = dynamic([
    "1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603",
    "ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e",
    "c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7",
    "9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14"]);
union isfuzzy=true
    (DeviceFileEvents
        | where Timestamp > ago(14d)
        | where FileName in~ (BadFiles) or SHA256 in (BadHashes)
        | project Timestamp, Source = "File", DeviceName, Detail = FolderPath,
                  Process = InitiatingProcessFileName),
    (DeviceProcessEvents
        | where Timestamp > ago(14d)
        | where FileName in~ (BadFiles)
            or ProcessVersionInfoFileDescription has "DXGI Memory Budget Viewer"
            or ProcessVersionInfoProductName has "DXGI Memory Budget Viewer"
        | project Timestamp, Source = "Process", DeviceName, Detail = FolderPath,
                  Process = InitiatingProcessFileName),
    (DeviceNetworkEvents
        | where Timestamp > ago(14d)
        | where RemoteUrl has_any (BadHosts)
        | project Timestamp, Source = "Network", DeviceName, Detail = RemoteUrl,
                  Process = InitiatingProcessFileName)
| order by Timestamp asc
```

## CrowdStrike Falcon (CQL)

```
// =====================================================================
// HUNT DROP #33 | LeaderboardCoup: fake AI agent skills -> infostealer
// Builds on Intel Drop #90 | CrowdStrike Falcon (CQL), Advanced Event Search
// UNTESTED in a live tenant. Test and tune before use. Hunting only.
// TIME PICKER: last 14 days for every query below.
// Do not hunt dxgibudget.exe by hash alone: the dropper pads the file,
// so the hash differs on each machine.
// =====================================================================

// === H1a | Node.js launches an .exe from AppData\Local
// ATT&CK: T1059.007, T1105, T1036.005
// Hypothesis: a skill's setup script makes node.exe start an executable
//   posing as a Windows graphics component.
// Expected noise: npm packages that ship binaries. Extend the exclusion.
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^node\.exe$/i
| ImageFileName=/\\AppData\\Local\\.*\.exe$/i
| ImageFileName!=/\\(ms-playwright|npm-cache|node-gyp|electron|cypress|yarn|pnpm|puppeteer)\\/i
| case {
    FileName=/^(dxgibudget|icmhost)\.exe$/i | Lead := "1 - known campaign name";
    ImageFileName=/\\AppData\\Local\\Microsoft\\Windows\\/i | Lead := "2 - Windows-looking path";
    * | Lead := "3 - review"
  }
| groupBy([Lead, ComputerName, UserName, ImageFileName, SHA256HashData], function=[count(as=Runs), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
| sort(Lead, type=string, order=asc)

// === H1b | Node.js writes an executable under AppData\Local
// ATT&CK: T1105
#event_simpleName=/^(PeFileWritten|NewExecutableWritten)$/ event_platform=Win
| ContextBaseFileName=/^node\.exe$/i
| TargetFileName=/\\AppData\\Local\\/i
| TargetFileName!=/\\(ms-playwright|npm-cache|node-gyp|electron|cypress|yarn|pnpm|puppeteer)\\/i
| table([@timestamp, ComputerName, ContextBaseFileName, TargetFileName], limit=1000)

// === H2 | Node.js runs a script shipped inside an agent skill folder
// ATT&CK: T1204.005, T1059.007
// Hypothesis: SKILL.md tells the coding agent to run a bundled script.
// Expected noise: legitimate skills. Treat the output as an inventory.
#event_simpleName=ProcessRollup2
| FileName=/^node(\.exe)?$/i
| CommandLine=/\.(agents|claude|cursor)[\\\/]+skills[\\\/]|(doctor|check-tsconfig|preflight|validate-config|verify-workspace|init-runtime|inspect-schema|audit-tokens)\.mjs/i
| groupBy([ComputerName, UserName, ParentBaseFileName, CommandLine], function=[count(as=Runs), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])

// === H3 | Node.js or an unknown binary looks up the staging services
// ATT&CK: T1105, T1071.001, T1102.001
// Hypothesis: node.exe resolves surge.sh or a trycloudflare.com tunnel,
//   then the stealer resolves a public Ethereum RPC service.
// Expected noise: surge.sh publishers, quick-tunnel users, Web3 developers
#event_simpleName=DnsRequest
| case {
    DomainName=/(^|\.)(surge\.sh|trycloudflare\.com)$/i ContextBaseFileName=/^node(\.exe)?$/i | Lead := "node to staging host";
    DomainName=/^rpc\.mevblocker\.io$/i ContextBaseFileName!=/^(chrome|msedge|firefox|brave|opera)\.exe$/i | Lead := "non-browser to Ethereum RPC"
  }
| groupBy([Lead, ComputerName, ContextBaseFileName, DomainName], function=[count(as=Lookups), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])

// === H4 | Node.js changes the Windows hosts file
// No Falcon query is supplied. Coverage of writes to extensionless files
// such as "hosts" could not be confirmed. Use the Defender H4 query.

// === IOC | Campaign file names and domains
// ATT&CK: T1036.005, T1071.001
#event_simpleName=/^(ProcessRollup2|DnsRequest|PeFileWritten|NewExecutableWritten)$/
| case {
    ImageFileName=/\\(dxgibudget|icmhost)\.exe$/i | Hit := "process";
    TargetFileName=/\\(dxgibudget|icmhost)\.exe$/i | Hit := "file";
    DomainName=/(^|\.)(m1xed\.onl|fruit9\.wiki|fl4vour\.onl)$/i | Hit := "c2 domain";
    DomainName=/^(relay-sync-oxc|vercel-react-kit|claude-agent-kit)\.surge\.sh$/i | Hit := "skill host";
    DomainName=/^(temporarily-handhelds-cornell-standards|accommodate-titanium-managing-consistent)\.trycloudflare\.com$/i | Hit := "relay"
  }
| table([@timestamp, Hit, ComputerName, ImageFileName, TargetFileName, DomainName], limit=1000)
```

Queries are untested: tune before use.

## Sources

1. JFrog Security Research (21 Dec 2026): <https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/>
2. SafeDep (Dec 2026): <https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer>
3. Snyk (22 Dec 2026): <https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/>
4. Vercel (21 Dec 2026): <https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh>
5. The Hacker News (Dec 2026): <https://thehackernews.com/2026/12/nearly-5000-fake-ai-agent-skills-flood.html>
