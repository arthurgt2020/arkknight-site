---
title: "Hunt Drop 37 | Lazarus BLINDINGCAN: Signed Binaries in AppData"
hypothesis: "If this toolset reached an endpoint, we'd find a signed Windows binary running from AppData beside a DLL with a system name. A fake Microsoft service may be keeping the backdoor alive."
attack: [T1574.001, T1036.005, T1543.003, T1547.005, T1555.003, T1056.001]
dataSources: ["Process events", "Image-load events", "Registry events", "File events"]
languages: [KQL, CQL]
drop: 37
risk: { likelihood: 3, impact: 4 }
status: published
date: 2026-12-28
---

Builds on [Intel Drop 99](/intel/intel-drop-99-lazarus-rebuilds-its-blindingcan-backdoo/).

## The hypothesis
If this toolset reached an endpoint, we'd find a signed Windows binary running from AppData beside a DLL with a system name. A fake Microsoft service may be keeping the backdoor alive.

## What to hunt
- wkspbroker.exe or AppVShNotify.exe running from AppData (T1574.001, T1036.005)
- A service called "Microsoft Diagnostics Toolset", or a new LSA security package (T1543.003, T1547.005)
- Chrome and Edge key theft files, keylogger output (T1555.003, T1056.001)

## Business risk
Stolen browser keys expose saved passwords and live sessions, so one laptop can open many systems. Gen Threat Labs reports victims in Japan and the Philippines. It doesn't know how the attackers first got in. Risk score: Likelihood 3 × Impact 4 = 12/25, HIGH

## Tune & triage
Don't allow-list by signer, because the launcher is genuinely signed. Use DLL hash and full path.

**Risk: 12/25 HIGH** (likelihood 3 × impact 4, analyst judgement). Intel confidence: HIGH. Detection fidelity: MEDIUM.

## Microsoft Defender (KQL)

```kusto
// =====================================================================
// HUNT DROP #37 | Lazarus BLINDINGCAN rewrite | Microsoft Defender XDR
// Builds on Intel Drop #99. Run date 28 Dec 2026.
// UNTESTED IN A LIVE TENANT: test and tune before use. Run each query separately.
// =====================================================================

// ---------------------------------------------------------------------
// QUERY 1 (H1) | Signed Windows binaries, or their proxy DLLs, running from AppData
// Hunt Drop #37 | ATT&CK: T1574.001, T1036.005
// Hypothesis: the operator copied a signed Microsoft binary into a user folder
//   next to a DLL named like a Windows library, so the binary loads the DLL.
// Expected noise: the binary half should be close to silent. The DLL half can hit
//   portable or per-user apps that ship private copies of these DLL names.
// ---------------------------------------------------------------------
let Hosts = dynamic(["wkspbroker.exe", "AppVShNotify.exe", "BdeUISrv.exe"]);
let ProxyDlls = dynamic(["sspicli.dll", "wininet.dll", "wtsapi32.dll"]);
union
(
    DeviceProcessEvents
    | where Timestamp > ago(14d)
    | where FileName in~ (Hosts) or ProcessVersionInfoOriginalFileName in~ (Hosts)
    | where FolderPath contains @"\AppData\"
    | project Timestamp, DeviceName, Finding = "Signed binary run from AppData", FileName, FolderPath, SHA256, Actor = InitiatingProcessFileName, ActorCommand = InitiatingProcessCommandLine
),
(
    DeviceImageLoadEvents
    | where Timestamp > ago(14d)
    | where FileName in~ (ProxyDlls) and FolderPath contains @"\AppData\"
    | project Timestamp, DeviceName, Finding = "System-named DLL loaded from AppData", FileName, FolderPath, SHA256, Actor = InitiatingProcessFileName, ActorCommand = InitiatingProcessCommandLine
)
| sort by Timestamp desc

// ---------------------------------------------------------------------
// QUERY 2 (H2) | Service or LSA persistence, plus the stager's NLS config files
// Hunt Drop #37 | ATT&CK: T1543.003, T1547.005
// Hypothesis: the stager is registered as a netsvcs service shown as
//   "Microsoft Diagnostics Toolset", or its DLL is added to LSA Security Packages.
// Expected noise: SSO, smart-card and VPN products can edit Security Packages.
//   Legitimate ServiceDll names ending in "ex.dll" exist: check signer and age.
// Note: the original service creation may be older than 30 days. Pair this with a
//   point-in-time check of the registry (live response) on high-value hosts.
// ---------------------------------------------------------------------
union
(
    DeviceRegistryEvents
    | where Timestamp > ago(14d)
    | extend Finding = case(
        RegistryKey contains @"\Control\Lsa" and RegistryValueName =~ "Security Packages", "LSA Security Packages changed",
        RegistryValueData =~ "Microsoft Diagnostics Toolset", "Service display name match",
        RegistryKey contains @"\Services\" and RegistryValueName =~ "ServiceDll" and RegistryValueData matches regex @"(?i)\\system32\\[a-z0-9_]+ex\.dll$", "ServiceDll ends in ex.dll",
        "")
    | where Finding != ""
    | project Timestamp, DeviceName, Finding, Detail = strcat(RegistryKey, " | ", RegistryValueName, " | ", RegistryValueData), InitiatingProcessFileName, InitiatingProcessCommandLine
),
(
    DeviceFileEvents
    | where Timestamp > ago(14d)
    | where FileName in~ ("C_27098.NLS", "C_27099.NLS", "C_27100.NLS", "C_27101.NLS", "C_27102.NLS")
    | project Timestamp, DeviceName, Finding = "BLINDINGCAN config file name", Detail = FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
)
| sort by Timestamp desc

// ---------------------------------------------------------------------
// QUERY 3 (H3) | Browser key theft, keylogger output and backdoor command output
// Hunt Drop #37 | ATT&CK: T1555.003, T1056.001, T1115, T1059.003
// Hypothesis: the operator pulled the Chrome / Edge App-Bound key to a text file,
//   ran the keylogger, or ran commands with output sent to a ~TMP file.
// Expected noise: low for the abk_ files. The ~TMP pattern can match old installers.
// Gap: small text files are short-lived and may not be recorded as file events.
// ---------------------------------------------------------------------
union
(
    DeviceFileEvents
    | where Timestamp > ago(14d)
    | where FileName in~ ("abk_chrome.txt", "abk_edge.txt", "ThumbCaches.db", "ClipCaches.db")
        or (FileName =~ "npu.dll" and FolderPath contains @"\AppData\Local\Intel\")
        or (FileName =~ "mscoree.dll" and FolderPath contains @"\AppData\Local\Intel\NPU\")
    | project Timestamp, DeviceName, Finding = "Credential theft or keylogger file", FileName, FolderPath, Actor = InitiatingProcessFileName, Command = InitiatingProcessCommandLine
),
(
    DeviceProcessEvents
    | where Timestamp > ago(14d)
    | where FileName =~ "cmd.exe"
    | where ProcessCommandLine matches regex @"(?i)>>.*\\~TMP[0-9a-f]+\.TMP.*2>&1"
    | project Timestamp, DeviceName, Finding = "Command output to ~TMP file", FileName, FolderPath, Actor = InitiatingProcessFileName, Command = ProcessCommandLine
)
| sort by Timestamp desc

// ---------------------------------------------------------------------
// QUERY 4 (IOC sweep) | Published C2 domains
// Hunt Drop #37 | ATT&CK: T1071.001, T1573.001
// Source: Gen Threat Labs, 23 Dec 2026. Both domains registered Aug 2026.
// Expected noise: none expected. Any hit goes to IR. Extend to 30 days if you can.
// ---------------------------------------------------------------------
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has_any ("coolinfo.online", "directormanage.site")
| project Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine
| sort by Timestamp desc

// ---------------------------------------------------------------------
// QUERY 5 (IOC sweep) | Published file hashes (on-disk files only)
// Hunt Drop #37 | ATT&CK: T1574.001, T1056.001, T1555.003
// Source: Gen Threat Labs, 23 Dec 2026. Hashes taken from memory captures are left
//   out because they will not match a file on disk.
// ---------------------------------------------------------------------
let Hashes = dynamic([
    "b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4",
    "34817cd16f40fa603353445b1fcf0ad38349d6eba67305e6b657da60becb2393",
    "6153ee1f6687b88f40d6b41e6885588662f1444360abd3b9f49bf769b2b63d4f",
    "ad3e15a6ecd1a8170351c160782ebba27be91b5ea7b321ab36eb50210e8ba6dc",
    "3af5231517cab5da9930b0cf5b78c834e7fe854310b1d7fd2609a776abc0d474",
    "b05b306636b59a8e6b615b2c33e420b024f6ed470b02840aa73903e3f409c564",
    "5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3",
    "22b5650755037e9b1432e7fdf02eb68b0898796f6b092db9b9e33cb0427cea61",
    "8e666f2a65191c4fe1edd378657022d80992398d4ccdb058bb41499299163d24",
    "bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a",
    "65d9bad2a743038bf27ed8afde624a5de13cdf8e25fb4539e80e9b98e6aab1d3"
]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(14d)
| where SHA256 in (Hashes)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName
| sort by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
// =====================================================================
// HUNT DROP #37 | Lazarus BLINDINGCAN rewrite | CrowdStrike Falcon (CQL)
// Builds on Intel Drop #99. Run date 28 Dec 2026.
// UNTESTED IN A LIVE TENANT: test and tune before use. Run each query separately.
// TIME WINDOW: set the time picker to 14 days (30 if retention allows).
// =====================================================================

// ---------------------------------------------------------------------
// QUERY 1 (H1) | Signed Windows binaries, or their proxy DLLs, in AppData
// Hunt Drop #37 | ATT&CK: T1574.001, T1036.005
// Hypothesis: the operator copied a signed Microsoft binary into a user folder
//   next to a DLL named like a Windows library, so the binary loads the DLL.
// Expected noise: the binary half should be close to silent. The DLL half can hit
//   portable or per-user apps that ship private copies of these DLL names.
// ---------------------------------------------------------------------
#event_simpleName=/^(ProcessRollup2|PeFileWritten|NewExecutableWritten)$/
| case {
    #event_simpleName=ProcessRollup2 ImageFileName=/\\AppData\\.*\\(wkspbroker|AppVShNotify|BdeUISrv)\.exe$/i | Finding := "Signed binary run from AppData";
    TargetFileName=/\\AppData\\.*\\(sspicli|wininet|wtsapi32)\.dll$/i | Finding := "System-named DLL written to AppData";
  }
| table([@timestamp, ComputerName, UserName, Finding, ImageFileName, TargetFileName, ParentBaseFileName, CommandLine, SHA256HashData])

// ---------------------------------------------------------------------
// QUERY 2 (H2) | Service or LSA persistence
// Hunt Drop #37 | ATT&CK: T1543.003, T1547.005
// Hypothesis: the stager is registered as a netsvcs service shown as
//   "Microsoft Diagnostics Toolset", or its DLL is added to LSA Security Packages.
// Expected noise: SSO, smart-card and VPN products can edit Security Packages.
//   Legitimate ServiceDll names ending in "ex.dll" exist: check signer and age.
// UNVERIFIED: public documentation does not confirm that AsepValueUpdate covers the
//   LSA Security Packages value or ServiceDll. Test with a benign change first.
// ---------------------------------------------------------------------
#event_simpleName=/^(AsepValueUpdate|CreateService)$/
| case {
    ServiceDisplayName="Microsoft Diagnostics Toolset" | Finding := "Service display name match";
    RegObjectName=/\\Control\\Lsa/i RegValueName=/^Security Packages$/i | Finding := "LSA Security Packages changed";
    RegValueName=/^ServiceDll$/i RegStringValue=/\\system32\\[a-z0-9_]+ex\.dll$/i | Finding := "ServiceDll ends in ex.dll";
  }
| table([@timestamp, ComputerName, Finding, ServiceDisplayName, ServiceImagePath, RegObjectName, RegValueName, RegStringValue])

// ---------------------------------------------------------------------
// QUERY 3 (H3) | Backdoor command output and keylogger DLLs
// Hunt Drop #37 | ATT&CK: T1059.003, T1056.001, T1115
// Hypothesis: the operator ran commands with output sent to a ~TMP file, or dropped
//   the keylogger plugin into the fake Intel folder.
// Expected noise: the ~TMP pattern can match old installers.
// Gap: no documented Falcon event was confirmed for small text files, so the
//   abk_chrome.txt / abk_edge.txt check has to be done on the host (RTR).
// ---------------------------------------------------------------------
#event_simpleName=/^(ProcessRollup2|PeFileWritten|NewExecutableWritten)$/
| case {
    #event_simpleName=ProcessRollup2 FileName=/^cmd\.exe$/i CommandLine=/>>.*\\~TMP[0-9a-f]+\.TMP.*2>&1/i | Finding := "Command output to ~TMP file";
    TargetFileName=/\\AppData\\Local\\Intel\\(npu|NPU\\mscoree)\.dll$/i | Finding := "Keylogger DLL path";
  }
| table([@timestamp, ComputerName, UserName, Finding, ParentBaseFileName, CommandLine, TargetFileName, SHA256HashData])

// ---------------------------------------------------------------------
// QUERY 4 (IOC sweep) | Published C2 domains
// Hunt Drop #37 | ATT&CK: T1071.001, T1573.001
// Source: Gen Threat Labs, 23 Dec 2026. Both domains registered Aug 2026.
// Expected noise: none expected. Any hit goes to IR.
// ---------------------------------------------------------------------
#event_simpleName=DnsRequest
| in(field=DomainName, values=["coolinfo.online", "*.coolinfo.online", "directormanage.site", "*.directormanage.site"], ignoreCase=true)
| table([@timestamp, ComputerName, DomainName, ContextBaseFileName])

// ---------------------------------------------------------------------
// QUERY 5 (IOC sweep) | Published file hashes (on-disk files only)
// Hunt Drop #37 | ATT&CK: T1574.001, T1056.001, T1555.003
// Source: Gen Threat Labs, 23 Dec 2026. Memory-capture hashes are left out.
// ---------------------------------------------------------------------
in(field=SHA256HashData, values=["b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4", "34817cd16f40fa603353445b1fcf0ad38349d6eba67305e6b657da60becb2393", "6153ee1f6687b88f40d6b41e6885588662f1444360abd3b9f49bf769b2b63d4f", "ad3e15a6ecd1a8170351c160782ebba27be91b5ea7b321ab36eb50210e8ba6dc", "3af5231517cab5da9930b0cf5b78c834e7fe854310b1d7fd2609a776abc0d474", "b05b306636b59a8e6b615b2c33e420b024f6ed470b02840aa73903e3f409c564", "5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3", "22b5650755037e9b1432e7fdf02eb68b0898796f6b092db9b9e33cb0427cea61", "8e666f2a65191c4fe1edd378657022d80992398d4ccdb058bb41499299163d24", "bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a", "65d9bad2a743038bf27ed8afde624a5de13cdf8e25fb4539e80e9b98e6aab1d3"])
| table([@timestamp, ComputerName, #event_simpleName, FileName, TargetFileName, SHA256HashData])
```

Queries are untested: tune before use.

## Sources

1. Gen Threat Labs (23 Dec 2026): <https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain>
2. The Hacker News (25 Dec 2026): <https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html>
3. BreachNews (Dec 2026): <https://breachnews.com/research/lazarus-blindingcan-v2-backdoor-indirect-syscalls-sideloading/>
4. MITRE ATT&CK, T1574.001: <https://attack.mitre.org/techniques/T1574/001/>
