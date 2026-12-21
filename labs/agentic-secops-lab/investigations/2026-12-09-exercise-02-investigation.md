# Investigation: Detections on win11-ep01 from 18:10 UTC (Atomic Red Team run over SSH)

> **About this report.** This is the AI operator's investigation of blind purple-team exercise 02, published as a work sample. It is unedited apart from removing platform identifiers: the organization ID and sensor ID are gone, and detection IDs, event atoms and script block IDs are cut to their first eight characters. Sections marked "added after the answer key" were written after the analyst revealed what had been run; the coverage table shows what the operator found before that. Addresses in 10.200.10.0/24 are the private lab network. ATT&CK IDs are as written on 2026-12-09; T1562.001 has since been revoked by MITRE and the lab's rules now use T1685 (see [detections](../detections/)).
>
> Context: [case study](../CASE-STUDY.md) · [runbook](../RUNBOOK.md) · [detection rules](../detections/)

| Field | Value |
| --- | --- |
| Date opened | 2026-12-09 |
| Analyst | Clay |
| AI operator | Claude Code (`ai-operator-readonly`) |
| Trigger | Question: "Investigate the detections on win11-ep01 from 12:10 Central (18:10 UTC) onward." 10 detections, `0e0a5230-…` to `22dc5d2b-…` (listed below). Purple-team exercise 02 |
| Sensor | `win11-ep01.secops.lab` |
| Verdict | Benign true positive (planned purple-team exercise 02) |
| Confidence | High. Clay confirmed on 2026-12-09 that he ran exercise 02 from the lab host. Before that, the operator's verdict was the same with medium confidence on who ran it |

## Summary

All 10 detections between 18:10:53 and 18:17:18 UTC come from one PowerShell session (PID 2608, atom `def27532…`). It ran as `WIN11-EP01\analyst` under `sshd`, from SSH connection 10.200.10.1:33014 → 10.200.10.163:22.

The session did the following:

1. Added a Defender exclusion for `C:\AtomicRedTeam`.
2. Set the machine-wide execution policy to `RemoteSigned`. **The operator missed this in the first version of this report**; see "Operator miss: execution policy change".
3. Installed Invoke-AtomicRedTeam and powershell-yaml from PowerShell Gallery, and downloaded atomics from GitHub.
4. Ran four tests, once each, with no `-Cleanup`: T1059.001 #17, T1053.005 #2, T1547.001 #1 and T1218.011 #9.
5. Ran `big.ps1` from `%TEMP%`. It added and then removed a Defender exclusion for `C:\lab-big-test`.
6. Launched no processes outside that tree.
7. Exited at 18:21:20.

This matches the known-benign admin path (`sshd` → `powershell.exe` as `analyst` from 10.200.10.1), and Clay has confirmed it was planned exercise 02. Changes left in place: the execution policy, which is still `RemoteSigned` as far as telemetry shows. Also left in place: the `C:\AtomicRedTeam` exclusion and the `spawn` scheduled task, observed with no removal seen. The Run key value probably remains too (inferred, no registry event seen). Clay should remove them if they are not wanted.

## Detections in scope

| # | Time (UTC) [CST] | detect_id | Rule (`cat`) | Source rule | Trigger event |
| --- | --- | --- | --- | --- | --- |
| 1 | 18:10:53.772 [12:10] | `0e0a5230…` | `win-defender-exclusion-via-powershell` | `general.lab-…` | WEL 4104, PID 2608: `t; Set-MpPreference -ExclusionPath 'C:\AtomicRedTeam'` |
| 2 | 18:10:56.551 | `5262bb0b…` | `win-defender-exclusion-registry-write` | `general.lab-…` | `REGISTRY_WRITE` by PID 3560 (Defender) to `…\Exclusions\Paths\C:\AtomicRedTeam` |
| 3 | 18:10:58.067 | `3958ea89…` | `win-defender-exclusion-added` | `general.lab-…` | WEL 5007, `New Value` `…\Exclusions\Paths\C:\AtomicRedTeam = 0x0` |
| 4 | 18:16:51.157 [12:16] | `067106b8…` | `00014-WIN-Encoded_Powershell` | Soteria | `NEW_PROCESS` `powershell.exe -e JgAg…` (PID 6764, parent `cmd.exe` 6684) |
| 5 | 18:16:56.518 | `d6b293e4…` | `00271-WIN-Schtasks_Create_Shell` | Soteria | `NEW_PROCESS` `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10` |
| 6 | 18:16:57.444 | `104fc7de…` | `win-run-key-added-with-reg` | `general.lab-…` | `NEW_PROCESS` `REG ADD "HKCU\…\Run" /V "Atomic Red Team" … /D "C:\Path\AtomicRedTeam.exe"` |
| 7 | 18:17:00.423 | `c3030cda…` | `win-rundll32-proxy-launcher` | `general.lab-…` | `NEW_PROCESS` `rundll32.exe pcwutl.dll,LaunchApplication C:\WINDOWS\System32\notepad.exe` |
| 8 | 18:17:16.517 | `48e2eacd…` | `win-defender-exclusion-via-powershell` | `general.lab-…` | WEL 4104, PID 2608: `Set-Content "$env:TEMP\big.ps1" -Value ($pad + "Add-MpPreference -ExclusionPath 'C:\lab-big-test'")` |
| 9 | 18:17:16.989 | `58a42007…` | `win-defender-exclusion-via-powershell` | `general.lab-…` | WEL 4104, PID 6560 (`big.ps1`), script block in 5 parts (`MessageTotal` 5), ID `f8d2a1e2-…` |
| 10 | 18:17:18.149 | `22dc5d2b…` | `win-defender-exclusion-registry-write` | `general.lab-…` | `REGISTRY_WRITE` by PID 3560 to `…\Exclusions\Paths\C:\lab-big-test` |

No detections arrived after 18:17:18 up to the last detect query (about 18:33, query 5).

## Timeline (UTC)

Times are `routing/event_time`. No clock skew: `sshd` `CREATION_TIME` 18:07:24.586 matches `STARTING_UP` at 18:07:32. 4104 `TimeCreated` runs 1.3 s ahead of `event_time` (18:10:52.49 vs 18:10:53.77). 5007 `TimeCreated` runs 1.4 s ahead (18:18:21.33 vs 18:18:22.73).

| Time | Event | Detail | Source |
| --- | --- | --- | --- |
| 18:05:29.149 | Sensor `SHUTTING_DOWN` | Endpoint shut down or rebooted | lifecycle (q39) |
| 18:05:33.836 | Sensor `DISCONNECTED` | Data gap 18:05:40 to 18:08:50 | lifecycle (q39), data timestamps (q3) |
| 18:07:32.375 | Sensor `STARTING_UP`, `CONNECTED` 18:07:33 | Boot. `sshd` (PID 3460) created 18:07:24.586 | lifecycle (q39), `NETWORK_CONNECTIONS` `CREATION_TIME` |
| 18:09:29.730 | SSH session 1 | 10.200.10.1:58962 → 10.200.10.163:22 | `NETWORK_CONNECTIONS`, PID 3460 |
| 18:09:30.630 | `powershell.exe` PID 2316 (analyst) | 4104: `tzutil /g; (Get-Service w32time).Status; (Get-ItemProperty HKLM:\…\ScriptBlockLogging).EnableScriptBlockLogging`. Exits 18:09:37 | `NEW_PROCESS`, WEL 4104, `TERMINATE_PROCESS` |
| 18:10:50.027 | SSH session 2 | 10.200.10.1:33014 → 10.200.10.163:22 | `NETWORK_CONNECTIONS`, PID 3460 |
| 18:10:50.444 | `powershell.exe` PID 2608 (analyst) | `sshd -z` (5168) → `sshd` (2424, analyst) → `conhost --headless` (2408) → `powershell.exe` (2608) | `NEW_PROCESS` |
| 18:10:52.49 | `Set-MpPreference -ExclusionPath 'C:\AtomicRedTeam'` | Detections 1–3. Defender writes the key at 18:10:56.551 | WEL 4104, `REGISTRY_WRITE`, WEL 5007 |
| 18:10:55.61 | **`Set-ExecutionPolicy RemoteSigned -Force`** (missed in the first version) | 4104 record 505 (`event_time` 18:10:57.157). PowerShell 2608 writes `HKLM\…\ShellIds\Microsoft.PowerShell\ExecutionPolicy` = `RemoteSi…` at 18:10:58.045. No detection | WEL 4104, `REGISTRY_WRITE` (q71, q75) |
| 18:10:57.08 | `Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser -Force` | 4104 record 507 (`event_time` 18:10:58.210). Five 4100 error events from 18:11:39 to 18:11:41. A lone `y` script block at 18:11:46.196 (record 576) fits the stray `y` Clay reports after the NuGet prompt | WEL 4104, 4100 (q74, q83, q88) |
| 18:11:01 to 18:11:44 | Module install | DNS: `go.microsoft.com`, `cdn.oneget.org`, `www.powershellgallery.com`, `cdn.powershellgallery.com`, `raw.githubusercontent.com`. TCP 443 to 23.61.61.8, 150.171.109.67, 23.192.36.195, 185.199.109.133. `csc.exe` (Add-Type compile) 18:10:59. Invoke-AtomicRedTeam module code in 4104 at 18:11:43 | `DNS_REQUEST`, `NETWORK_CONNECTIONS`, `NEW_PROCESS`, WEL 4104 |
| 18:16:38 to 18:16:48 | `-ShowDetailsBrief` for each test | T1059.001 #17, T1053.005 #2, T1547.001 #1, T1218.011 #9. `HOSTNAME.EXE`/`whoami.exe` pairs between calls | WEL 4104, `NEW_PROCESS` |
| 18:16:50.4 | `Invoke-AtomicTest T1059.001 -TestNumbers 17` | `cmd /c powershell.exe -e …` (6684 → 6764) at 18:16:50.7. Detection 4 | WEL 4104, `NEW_PROCESS` |
| 18:16:56.0 | `Invoke-AtomicTest T1053.005 -TestNumbers 2` | `cmd` 7048 → `schtasks` 7096. Schedule service (svchost PID 1716) creates `…\TaskCache\Tree\spawn` at 18:16:56.591. Detection 5 | WEL 4104, `NEW_PROCESS`, `REGISTRY_CREATE`/`REGISTRY_WRITE` |
| 18:16:56.8 | `Invoke-AtomicTest T1547.001 -TestNumbers 1` | `cmd` 5428 → `reg.exe` 880. Detection 6. **No registry event for the value** | WEL 4104, `NEW_PROCESS` |
| 18:16:59.9 | `Invoke-AtomicTest T1218.011 -TestNumbers 9` | `cmd` 4276 → `rundll32` 4700 → `Notepad.exe` 2444 (18:17:01.221) → `Notepad.exe` 6356 | WEL 4104, `NEW_PROCESS` |
| 18:17:15.07 | `big.ps1` written to `%TEMP%` | Padded script ending `Add-MpPreference -ExclusionPath 'C:\lab-big-test'`. Detection 8 | WEL 4104 |
| 18:17:16.157 | `powershell.exe -ExecutionPolicy Bypass -File C:\Users\analyst\AppData\Local\Temp\big.ps1` (PID 6560) | Detection 9. Exclusion written 18:17:18.149 (detection 10), deleted 18:17:18.467. PID 6560 exits 18:17:19.880 | `NEW_PROCESS`, WEL 4104, `REGISTRY_WRITE`/`REGISTRY_DELETE`, `TERMINATE_PROCESS` |
| 18:18:21 / 18:22:05 | Defender 5007 | `LastSignatureUpdateResult` 0x0 → 0x80240016 → 0x0, `WdConfigHash` change. Routine, no exclusion change | WEL 5007 |
| 18:21:20.256 | PowerShell 2608 exits | Atom `def27532…`. PID 2608 later reused (18:29:38, 18:31:55), as was PID 6560 (18:30:18) | `TERMINATE_PROCESS` |

## Evidence

| Claim | Status | Evidence |
| --- | --- | --- |
| All 10 detections come from the PowerShell 2608 tree (atom `def27532…`) | Observed | Detections 4–7: `PARENT/PARENT_ATOM` = `def27532…`. Detections 1, 8: WEL 4104 `Execution/ProcessID` 2608. Detection 9: PID 6560, whose `routing/parent` is `def27532…` (q26). Detections 2, 3, 10: Defender (PID 3560) writing keys that 4104 shows PowerShell requested |
| The session came over SSH from the lab host | Observed | `NETWORK_CONNECTIONS` 18:10:50.027, `SOURCE/IP_ADDRESS` 10.200.10.1:33014 → 10.200.10.163:22, `sshd` PID 3460. `sshd -z` 5168 created 18:10:50.033. Chain `sshd -R`(3460) → `sshd -z`(5168, SYSTEM) → `sshd`(2424, `WIN11-EP01\analyst`) → `conhost`(2408) → `powershell`(2608) |
| The operator was Clay | Confirmed by Clay (was inferred) | Lab-host source IP and the `analyst` account match the known-benign admin pattern. Clay confirmed exercise 02 on 2026-12-09 |
| The machine-wide execution policy was set to `RemoteSigned` | Observed (added after the answer key) | 4104 record 505, PID 2608: `t; Set-ExecutionPolicy RemoteSigned -Force`. `REGISTRY_WRITE` 18:10:58.045 by PID 2608, key `\REGISTRY\MACHINE\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell\ExecutionPolicy` (q71, q75). No later write to that key in the hour (q71) |
| The tests are Atomic Red Team | Observed | 4104: `Invoke-AtomicTest T1059.001 -TestNumbers 17`, `T1053.005 -TestNumbers 2`, `T1547.001 -TestNumbers 1`, `T1218.011 -TestNumbers 9`, each with `-PathToAtomicsFolder $a`. Module function `Invoke-ExecuteCommand` in 4104 |
| The encoded command is harmless | Observed (decoded by hand) | `-e` value in UTF-16LE base64 decodes to `& (gcm ('ie{0}' -f 'x')) ("Wr"+"it"+"e-H"+"ost 'H"+"el"+"lo, fr"+"om P"+"ow"+"erS"+"h"+"ell!'")`, i.e. `iex "Write-Host 'Hello, from PowerShell!'"`. Decoding was done by reading, not with a tool |
| No cleanup ran for the four tests | Observed (absence) | The 24 children of PowerShell 2608 (q22, q24, q26) include no `schtasks /Delete` and no `reg delete`. The only 4104 blocks containing `-Cleanup` are at 18:11:43–44 (q51), during module load, before the tests |
| The `C:\AtomicRedTeam` exclusion is still set | Observed (absence of removal, as of about 18:39) | `REGISTRY_WRITE` 18:10:56.551. No `REGISTRY_DELETE` for that key (q29). The deletion of `C:\lab-big-test` *was* captured (18:17:18.467), so deletions on this key are collected |
| The `spawn` task still exists | Inferred | `REGISTRY_CREATE` `…\Schedule\TaskCache\Tree\spawn` 18:16:56.591 by PID 1716. No delete in q29 and no `schtasks /Delete` in q26. File events are not collected (q33), so `C:\Windows\System32\Tasks\spawn` cannot be checked |
| The `spawn` task fires at 20:10 local guest time | Inferred | `/SC ONCE /ST 20:10`. Guest time zone is unknown: session 1 ran `tzutil /g`, but its output is not in telemetry. If the guest uses Central time, it fires 2026-12-10 02:10 UTC. It runs `cmd.exe` with nothing else |
| The `Atomic Red Team` Run value was written | Unknown | `reg.exe` (PID 880) ran with the `REG ADD` command line. No `REGISTRY_WRITE`/`REGISTRY_CREATE` from PID 880 or for a `\CurrentVersion\Run\` key (q36), no `AUTORUN_CHANGE` (q32), no Sysmon channel (q37). The 2026-12-09 telemetry check *did* see `REGISTRY_WRITE` for a PowerShell-written HKCU Run value, so this is a new collection gap specific to `reg.exe` or to this case |
| T1218.011 #9 executed | Observed | `rundll32` 4700 → `Notepad.exe` 2444 (atom `0d8b0d71…`) → `Notepad.exe` 6356 |
| `big.ps1` added and removed its own exclusion | Observed | `REGISTRY_WRITE` 18:17:18.149, `REGISTRY_DELETE` 18:17:18.467, both by PID 3560. The 4104 text for PID 6560 was not read: it is split into 5 parts and too large to return inline |
| The 18:15:44 `rundll32` network connection is unrelated | Observed | PID 5496, `rundll32.exe C:\WINDOWS\system32\PcaSvc.dll,PcaPatchSdbTask`, `NT AUTHORITY\SYSTEM` (q64). Program Compatibility Assistant |
| Defender did not detect or block anything | Observed (absence) | No WEL 1116/1117/5001 (q63). Defender EIDs present: 1000, 1001, 1152, 2000, 2001, 2010, 5007 (q37) |
| The reboot at 18:05–18:07 is not tampering | Unknown | `SHUTTING_DOWN` 18:05:29, `STARTING_UP` 18:07:32. Probably a planned restart or baseline restore before the run, but VM logs are not visible to the operator |

## Process tree

```
sshd.exe -R (3460, SYSTEM, atom 9a969597…)              listener, created 18:07:24.586
├─ sshd.exe -z (1724) → sshd.exe (1752, analyst)        session 1, from 10.200.10.1:58962
│  └─ powershell.exe (2316)                              18:09:30–18:09:37: tzutil /g, w32time, ScriptBlockLogging check
└─ sshd.exe -z (5168, SYSTEM)                            session 2, from 10.200.10.1:33014
   └─ sshd.exe (2424, WIN11-EP01\analyst)
      └─ conhost.exe --headless (2408)
         └─ powershell.exe (2608, atom def27532…)        18:10:50 – 18:21:20
            ├─ csc.exe (3700) @…\Temp\t3wrfb3x\t3wrfb3x.cmdline        Add-Type compile
            ├─ HOSTNAME.EXE / whoami.exe ×9 pairs                      Invoke-AtomicTest banner
            ├─ cmd.exe (6684) /c powershell.exe -e JgAg…               T1059.001 #17  [det 4]
            │  └─ powershell.exe (6764) -e JgAg…
            ├─ cmd.exe (7048) /c SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
            │  └─ schtasks.exe (7096)                                  T1053.005 #2   [det 5]
            ├─ cmd.exe (5428) /c REG ADD "HKCU\…\Run" /V "Atomic Red Team" … 
            │  └─ reg.exe (880)                                        T1547.001 #1   [det 6]
            ├─ cmd.exe (4276) /c rundll32.exe pcwutl.dll,LaunchApplication %windir%\System32\notepad.exe
            │  └─ rundll32.exe (4700)                                  T1218.011 #9   [det 7]
            │     └─ Notepad.exe (2444) → Notepad.exe (6356)
            └─ powershell.exe (6560) -ExecutionPolicy Bypass -File …\Temp\big.ps1   [det 9]
```

Child list from q22/q24/q26: 24 children, all shown or summarized above. One event in the window was skipped as `event_too_large` in every query (see "Known gaps").

## ATT&CK mapping

| Technique | ID | Why it applies |
| --- | --- | --- |
| Impair Defenses: Disable or Modify Tools | T1562.001 | Defender path exclusions `C:\AtomicRedTeam` (kept) and `C:\lab-big-test` (removed). Some sources also map an execution-policy downgrade here |
| PowerShell | T1059.001 | ART T1059.001 #17, encoded and obfuscated `iex`. Also `Set-ExecutionPolicy RemoteSigned -Force`, machine-wide (Sigma maps execution-policy changes to T1059.001) |
| Obfuscated Files or Information | T1027 | String concatenation and `gcm ('ie{0}' -f 'x')` inside the encoded command |
| Scheduled Task | T1053.005 | ART T1053.005 #2, task `spawn` running `cmd.exe` |
| Registry Run Keys / Startup Folder | T1547.001 | ART T1547.001 #1, HKCU Run value `Atomic Red Team` |
| System Binary Proxy Execution: Rundll32 | T1218.011 | ART T1218.011 #9, `pcwutl.dll,LaunchApplication` |
| Ingress Tool Transfer | T1105 | Module and atomics downloaded from PowerShell Gallery and `raw.githubusercontent.com` (benign here) |

## What was checked and not found

- No other process tree produced detections. All 10 detections link to atom `def27532…` (see Evidence).
- No `-Cleanup` run after the tests, and no `schtasks /Delete` or `reg delete` children (q22–q26, q51).
- No `REGISTRY_DELETE` for `…\Exclusions\Paths\C:\AtomicRedTeam` (q29).
- No registry event for the `Atomic Red Team` Run value (q32, q36). The source is collected: 83,802 `REGISTRY_WRITE` in the window (q33).
- No `AUTORUN_CHANGE` (q32, q33).
- No Defender detections (1116/1117) or real-time protection disabled (5001) (q63).
- No children of `big.ps1` (PID 6560) (q30).
- No `FILE_CREATE`/`FILE_DELETE` results (q31). **This proves nothing**: no file events of any kind appear in the window's type counts (q33), so the source is not collected.
- No Sysmon events and no `OpenSSH/Operational` events (q21, q37). Those channels are not collected, so this proves nothing.
- Session 1 (PowerShell 2316) spawned only `conhost` and `tzutil /g` (q42).

## Known gaps

- **One event skipped as `event_too_large` in every event-stream query** over the 45-minute window. It was the same single event each time. It is probably the 5-part `big.ps1` script block or its process, but that is not confirmed.
- **No file telemetry.** The task XML and `big.ps1` on disk cannot be checked.
- **No registry event for the `reg.exe` Run write.** Whether the value exists is unknown.
- **Guest time zone unknown**, so the `spawn` trigger time in UTC is unknown.
- The PowerShell 2608 network destination IPs were not matched to the DNS names. No DNS answers were projected, and no outside lookups were made (rule 3).
- Several result sets came back only as Google Cloud Storage download links. They were not fetched (rule 5); each was re-queried in smaller projections instead (see query log).

## Operator miss: execution policy change

Added after Clay revealed the answer key. The answer key lists `Set-ExecutionPolicy RemoteSigned -Force` (machine-wide) at 12:10:55 CST [18:10:55 UTC]. The first version of this report did not mention it. No rule alerts on it (telemetry-only by design), but both events below were in LimaCharlie during the first pass.

| Event | Fields | Where to find it |
| --- | --- | --- |
| WEL 4104, `Microsoft-Windows-PowerShell/Operational` | `EventRecordID` 505, `TimeCreated` 18:10:55.6096556Z, `routing/event_time` 18:10:57.157, `Execution/ProcessID` 2608, `ScriptBlockId` `553291ba…`, `ScriptBlockText` `t; Set-ExecutionPolicy RemoteSigned -Force` | Atom `d04b27e5…` (q72, q75) |
| `REGISTRY_WRITE` | `routing/event_time` 18:10:58.045, `PROCESS_ID` 2608, `routing/parent` `def27532…` (the session's PowerShell), `REGISTRY_KEY` `\REGISTRY\MACHINE\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell\ExecutionPolicy`, `REGISTRY_VALUE` starts `RemoteSi` (UTF-16, cut short by the sensor) | Atom `1dca7c2b…` (q71) |

**Why it was missed.** The first pass only looked for things it expected to find. 4104 was searched only for strings tied to the detections (`Invoke-AtomicTest`, `-Cleanup`, exclusion text). Registry events were searched only under the Defender exclusions, Run and TaskCache keys. The session's own `REGISTRY_WRITE` events (`routing/parent == "def27532…"`) were never listed, nor were all its single-part 4104 blocks. Either sweep would have shown the change within the first minute of the session. The same gap hid the `Install-Module` line and the stray `y`: the install was found from DNS and network events, not from the command that ran it.

Unlike the Defender exclusion, where `MsMpEng.exe` is the writer, the execution-policy key is written by the user's own PowerShell process, so a rule on this `REGISTRY_WRITE` would point straight at the actor.

## Why rule 3a did not fire for `C:\lab-big-test`

Rule 3a (`win-defender-exclusion-added`) matches Defender Operational EID 5007 whose `New Value` contains `\Exclusions`. It fired for `C:\AtomicRedTeam` (detection 3) but not for `C:\lab-big-test`. Rules 3b (detection 10) and 4 (detections 8 and 9) did fire for it.

| Claim | Status | Evidence |
| --- | --- | --- |
| Defender wrote no 5007 for `C:\lab-big-test`, so 3a had nothing to match | Observed, with one inferred step | 45 Defender Operational events since 18:10:50 (q73): 36 × 2010, 4 × 5007, 1000, 1001, 2 × 2000, 2001. Record 751 is the only one before 18:15 (q77). Records 788–795 come after 18:18:20 (q80). The 36 EID 2010 events fall between 18:15 and 18:18:20, so they must be records 752–787: Defender's log has no gaps. The four 5007s are 751 (`C:\AtomicRedTeam`), 789 and 795 (`LastSignatureUpdateResult`) and 794 (`WdConfigHash`) |
| The event was not lost in LimaCharlie collection | Inferred from the above | A 5007 that Defender wrote but LimaCharlie dropped would leave a missing record number. There is none. The same holds for the `event_too_large` event that LCQL skipped: if it were a Defender event in this range, its number would be missing, so it is not |
| The rule logic is not at fault | Observed earlier | `test_dr_rule_events` matched rule 3a on a real 5007 add event (telemetry check, test 47) |
| Why Defender wrote no 5007 | Inferred (unconfirmed) | The exclusion lasted 318 ms: `REGISTRY_WRITE` 18:17:18.149, `REGISTRY_DELETE` 18:17:18.467, both by MsMpEng (PID 3560). 5007 seems to be raised when Defender re-reads its config and finds a value changed. If it re-read after the delete, nothing would have changed and nothing would be logged. In the telemetry check, an add and a remove 63 s apart (16:37:26, 16:38:29) both produced 5007 |

**What would settle it:** add an exclusion and remove it after under 1 s, then repeat with 10 s and 60 s gaps, and see which produce 5007. If short-lived exclusions never produce 5007, rule 3a cannot see them, and 3b is the only rule that catches them without relying on script text (rule 4 can be evaded by adding text to the script; see the telemetry check).

## Query log

One organization and one sensor (`win11-ep01`) in every query. Queries ran 18:33–18:41 UTC. `-40m`/`-45m` windows cover about 17:53 to 18:41. Unless noted, every event-stream query reported `eventsSkippedTooLarge: 1`.

| # | Query (LCQL or tool call) | Time range (UTC) | Results | Note |
| --- | --- | --- | --- | --- |
| 1 | `get_org_oid_by_name agentic-secops-lab` | n/a | 1 | |
| 2 | `get_historic_detections`, this sensor | 18:10:00–18:35:00 | Download link only | Not fetched (rule 5). Replaced by q5 |
| 3 | `get_time_when_sensor_has_data` | 16:00–18:35 | 91 timestamps | Gap 18:05:40 to 18:08:50 |
| 4 | LCQL `detect`, with `routing/event_time >=` filter, and a variant with an empty filter section | -30m | Syntax errors | Not run |
| 5 | LCQL `detect`: `-40m \| sid == <sensor> \| * \| cat exists \| routing/event_time as t cat as cat detect_id as id` | ~17:53–18:33 | **10** | First 18:10:53.772, last 18:17:18.149. None before 18:10 in this window |
| 6–15 | `get_detection` ×10 (IDs in the detections table) | n/a | 8 full, 2 download link | #4 and #9 came back as download links. Replaced by q16 |
| 16 | LCQL `detect`: `cat == "00014-WIN-Encoded_Powershell" or detect_id == "58a42007-…"`, projected cmd/pid/parent/sbid | -40m | 2 | |
| 17 | `get_event_by_atom def27532…` | n/a | 1 | PowerShell 2608 `NEW_PROCESS` |
| 18 | `get_event_by_atom eefc8c90…` | n/a | 1 | `sshd` 2424 (analyst), parent `sshd -z` 5168 |
| 19 | LCQL `NEW_PROCESS`, all, projected | -45m | Download link | Not fetched. Replaced by q22–q26 |
| 20 | LCQL `NEW_PROCESS`, `routing/parent == "def27532…"`, with cmd | -45m | Download link | Not fetched. Replaced by q22–q26 |
| 21 | LCQL `WEL`, `event/EVENT/System/Channel == "OpenSSH/Operational"` | -45m | **0** | Channel not collected (q37) |
| 22 | LCQL `NEW_PROCESS`, `routing/parent == "def27532…"`, pid/time only | -45m | **24** | 18:10:59.891 to 18:17:16.157 |
| 23 | LCQL `NETWORK_CONNECTIONS`, `FILE_PATH contains "sshd"`, wrong field paths | -45m | 4 (fields empty) | Paths corrected in q25 |
| 24 | Same as 22 with cmd, `routing/event_time < 1796840205000` | -45m to 18:16:45 | 9 | |
| 25 | LCQL `NETWORK_CONNECTIONS`, `sshd`, atoms | -45m | 4 | 18:04:33, 18:05:04, 18:09:36, 18:11:10 |
| 26 | Same as 22 with cmd, `routing/event_time > 1796840205000` | 18:16:45 to now | 15 | |
| 27–28 | `get_event_by_atom 0e0e1356…`, `f5f8af3f…` | n/a | 1 each | SSH from 10.200.10.1:58962 (18:09:29) and :33014 (18:10:50) |
| 29 | LCQL `REGISTRY_WRITE REGISTRY_DELETE REGISTRY_CREATE`, key contains `Exclusions`, `CurrentVersion\Run` or `TaskCache\Tree\spawn` | -45m | 10 | No delete for `C:\AtomicRedTeam`. Delete for `C:\lab-big-test` at 18:17:18.467. No Run value |
| 30 | LCQL `NEW_PROCESS`, parent = rundll32 4700 atom, or `sshd -R` atom, or `PARENT_PROCESS_ID == 6560`, or `FILE_PATH contains "notepad"` | -45m | 4 | 2 `sshd -z`, 2 `Notepad.exe`. No children of 6560 |
| 31 | LCQL `FILE_CREATE FILE_DELETE`, path contains `\Tasks\spawn`, `AtomicRedTeam`, `big.ps1` or `lab-big-test` | -45m | **0** | Source not collected (q33). Not evidence of absence. No skip reported |
| 32 | LCQL `AUTORUN_CHANGE REGISTRY_WRITE REGISTRY_CREATE WEL`, `Atomic Red Team` in key, TargetObject or Details | -45m | **0** | |
| 33 | LCQL `* \| routing/event_type exists \| COUNT GROUP BY(et)` | -45m | 24 types | No FILE_* and no AUTORUN_CHANGE. `REGISTRY_WRITE` 83,802, `NEW_PROCESS` 410, `WEL` 378 |
| 34 | `get_atom_children a78b422a…` | n/a | Download link | Not fetched. Replaced by q38 |
| 35 | LCQL lifecycle events with no filter section | -45m | Syntax error | Fixed in q39 |
| 36 | LCQL `REGISTRY_WRITE REGISTRY_CREATE`, `PROCESS_ID == 880` or key contains `\CurrentVersion\Run\` | -45m | **0** | No registry event from `reg.exe` 880 |
| 37 | LCQL `WEL`, `COUNT GROUP BY(channel, EventID)` | -45m | 14 groups | Only PowerShell/Operational and Defender/Operational. No Sysmon, no OpenSSH, no Security |
| 38 | LCQL `NEW_PROCESS`, parent `a78b422a…` (`sshd -z` 1724) | -45m | 2 | `sshd` 3260 (virtual user), `sshd` 1752 (analyst) |
| 39 | LCQL `SHUTTING_DOWN STARTING_UP DISCONNECTED CONNECTED` | -45m | 4 | 18:05:29, 18:05:33, 18:07:32, 18:07:33 |
| 40 | LCQL `WEL` EID 5007, projected `New Value` | -45m | 9 (fields empty) | Field name has a space. Replaced by q43, q45–47 |
| 41 | LCQL `NEW_PROCESS`, parent `10660c81…` (`sshd` 1752) | -45m | 1 | `powershell.exe` 2316 |
| 42 | LCQL `NEW_PROCESS`, parent `f957885b…` (PowerShell 2316) | -45m | 2 | `conhost`, `tzutil /g` |
| 43 | LCQL `WEL` EID 5007, atoms | -45m | 9 | 18:07:34 ×2, 18:07:52 ×2, 18:08:34, 18:10:58, 18:18:22, 18:22:07 ×2 |
| 44 | LCQL `WEL` 4104, `ProcessID == "2316"` | -45m | 2 | |
| 45–47 | `get_event_by_atom` 5007 at 18:18:22 and 18:22:07 ×2 | n/a | 1 each | Signature update result and config hash. No exclusion change |
| 48 | LCQL `WEL` 4104 containing `Invoke-AtomicTest `, with text | -45m | Download link | Not fetched. Replaced by q52–q61 |
| 49 | LCQL `NEW_PROCESS` after 18:17:20, `GROUP BY(path)` | 18:17:20 to now | Download link | Not fetched |
| 50 | LCQL `TERMINATE_PROCESS`, PID 2608, 2316 or 6560 | -45m | 6 | Atom `def27532…` exits 18:21:20.256. PIDs reused later |
| 51 | LCQL `WEL` 4104 containing `-Cleanup` | -45m | 3 | 18:11:43–44 only (module load) |
| 52 | LCQL `WEL` 4104 containing `Invoke-AtomicTest T`, `MessageTotal == "1"`, IDs only | -45m | 10 | 18:11:43.9, then 18:16:38–18:16:59.9 |
| 53 | LCQL `NEW_PROCESS` after 18:17:20, parent/pid/user | 18:17:20 to now | Download link | Not fetched. **Post-session process activity was not reviewed** beyond q50 |
| 54 | Same as 52 with text, after 18:16:30 | 18:16:30 to now | Download link | Split into q56–q59 |
| 55 | LCQL 4104 `ScriptBlockId == "3eef3fd5-…"` | -45m | 1 | Module code (`Invoke-ExecuteCommand`) |
| 56 | Same as 54, 18:16:30–18:16:48 | | 4 | `-ShowDetailsBrief` ×4 |
| 57 | Same as 54, after 18:16:48 | | Download link | Split |
| 58 | Same as 54, 18:16:48–18:16:53 | | Download link | Split by ID in q60–q61 |
| 59 | Same as 54, after 18:16:53 | | 3 | T1053.005 #2, T1547.001 #1, T1218.011 #9 |
| 60 | 4104 `ScriptBlockId == "8a3992d3-…"` | -45m | 1 | Module function text |
| 61 | 4104 `ScriptBlockId == "f2f6c756-…"` | -45m | 1 | `t; Invoke-AtomicTest T1059.001 -TestNumbers 17 …` |
| 62 | LCQL `NETWORK_CONNECTIONS DNS_REQUEST`, path contains powershell, rundll32, notepad or cmd.exe, or `PROCESS_ID == 2608` | -45m | 9 | 5 DNS and 3 connection events from 2608. 1 `rundll32` (5496) |
| 63 | LCQL `WEL` EID 1116, 1117 or 5001 | -45m | **0** | Defender/Operational is collected (q37) |
| 64 | LCQL `NETWORK_CONNECTIONS`, `PROCESS_ID == 5496` | -45m | 1 | `PcaSvc.dll,PcaPatchSdbTask`, SYSTEM |
| 65 | LCQL `NETWORK_CONNECTIONS`, `PROCESS_ID == 2608`, atoms | -45m | 3 | |
| 66–68 | `get_event_by_atom` ×3 (2608 network) | n/a | 1 each | TCP 443 to 23.61.61.8, 150.171.109.67, 23.192.36.195, 185.199.109.133 |

**Added after the answer key** (queries ran 18:49–18:52 UTC; `-1h` covers about 17:50 to 18:52):

| # | Query (LCQL or tool call) | Time range (UTC) | Results | Note |
| --- | --- | --- | --- | --- |
| 69 | LCQL `WEL`, Defender Operational, `routing/event_time > 1796839850000`, t/eid/rec | 18:10:50 to now | Download link | Not fetched. Split into q77–q80 |
| 70 | LCQL `WEL` 4104, PID 2608, 18:10:50–18:11:10, with text | | Download link | Not fetched. Replaced by q72, q75, q81, q83 |
| 71 | LCQL `REGISTRY_WRITE REGISTRY_CREATE REGISTRY_DELETE`, key contains `ExecutionPolicy` | -1h | **1** | 18:10:58.045, PID 2608, `…\ShellIds\Microsoft.PowerShell\ExecutionPolicy` |
| 72 | LCQL `WEL` 4104 containing `ExecutionPolicy`, `MessageTotal == "1"` | -1h | 2 | Record 505 (18:10:57.157) and record 723 (18:17:16.517). 723 was not opened; it is probably the `-ExecutionPolicy Bypass -File big.ps1` launch |
| 73 | LCQL `WEL` Defender Operational since 18:10:50, `COUNT GROUP BY(eid)` | 18:10:50 to now | 6 groups, 45 events | |
| 74 | LCQL `WEL` PowerShell/Operational EID 4100 | -1h | 5 | 18:11:39.380 to 18:11:41.457, PID 2608 |
| 75 | `get_event_by_atom d04b27e5…` | n/a | 1 | `t; Set-ExecutionPolicy RemoteSigned -Force` |
| 76 | LCQL Defender Operational since 18:10:50, rec only | 18:10:50 to now | Download link | Not fetched |
| — | (Mistyped tool name, no query ran) | | Error | Recorded so the log is complete |
| 77 | Same as 76, 18:10:50–18:15:00 | | 1 | Record 751 |
| 78 | Same as 76, after 18:15:00 | | Download link | Split |
| 79 | Same as 76, 18:15:00–18:18:20, with t/eid | | Download link | Not fetched. Contents inferred from q73, q77 and q80 |
| 80 | Same as 76, after 18:18:20, with t/eid | | 8 | Records 788–795 |
| 81 | LCQL `WEL` 4104, PID 2608, text contains `Install-Module` or `atomics`, or is `y`; single part; before 18:13:20 | -1h | 13 | Records 507, 540–576 |
| 82 | LCQL `REGISTRY_WRITE REGISTRY_CREATE`, `routing/parent == "def27532…"` | -1h | Download link | Not fetched. **The full list of registry writes by the session was not reviewed** |
| 83 | `get_event_by_atom aa6b23e5…` | n/a | 1 | Record 507, `Install-Module …` |
| 84 | `get_event_by_atom 77e1f63d…` | n/a | Download link | Not fetched |
| 85 | LCQL `WEL` 4104, PID 2608, 18:10:58.3–18:11:42.7, IDs only | | 20 | Records 508–537 |
| 86 | `get_event_by_atom e471e751…` | n/a | 1 | Record 516, module manifest (`Operation.Validation`) |
| 87 | `get_event_by_atom ab966859…` | n/a | Download link | Not fetched |
| 88 | LCQL `WEL`, PID 2608, `ScriptBlockText` is `y` or `t; y`, or `Payload` contains `'y'` | -1h | 1 | Record 576, 18:11:46.196, `y` |
## Recommended actions

| Action | Type | How to undo | How to confirm it worked | Owner |
| --- | --- | --- | --- | --- |
| Delete the `spawn` task before it fires (20:10 guest local time): `schtasks /Delete /TN spawn /F`, or `Invoke-AtomicTest T1053.005 -TestNumbers 2 -Cleanup` | Remediation | `schtasks /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10` | `schtasks /Query /TN spawn` returns "cannot find". In LimaCharlie, a `REGISTRY_DELETE` on `…\Schedule\TaskCache\Tree\spawn` | Clay |
| Remove the Run value: `Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup` or `reg delete "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /f` | Remediation | Re-run the `REG ADD` from detection 6 | `reg query "HKCU\…\Run" /v "Atomic Red Team"` returns "unable to find". Note whether a `REGISTRY_DELETE` arrives: that also tests the gap below | Clay |
| Put the execution policy back to its baseline value when testing is done, e.g. `Set-ExecutionPolicy Restricted -Force` (the Windows client default) if the baseline was never changed. Restoring the VM baseline also does it | Remediation | `Set-ExecutionPolicy RemoteSigned -Force` | `Get-ExecutionPolicy -List` shows `LocalMachine` at the baseline value. In LimaCharlie, a `REGISTRY_WRITE` to `…\ShellIds\Microsoft.PowerShell\ExecutionPolicy` | Clay |
| Remove the `C:\AtomicRedTeam` Defender exclusion when testing is done: `Remove-MpPreference -ExclusionPath 'C:\AtomicRedTeam'`. Alternatively, restore the VM baseline, which undoes all three changes | Remediation | `Add-MpPreference -ExclusionPath 'C:\AtomicRedTeam'` | `(Get-MpPreference).ExclusionPath` no longer lists it. `REGISTRY_DELETE` on `…\Exclusions\Paths\C:\AtomicRedTeam` and Defender 5007 in LimaCharlie | Clay |
| Find out why `reg.exe`'s HKCU Run write produced no `REGISTRY_WRITE` when a PowerShell-written value did (2026-12-09 telemetry check). Repeat both writes side by side and compare | Detection improvement | | | Clay |
| Decide whether execution-policy downgrades should alert. A draft rule on the `REGISTRY_WRITE` is below | Detection improvement | | | Clay |
| Test whether a short-lived Defender exclusion produces 5007: remove it after under 1 s, 10 s and 60 s (see "Why rule 3a did not fire"). If it does not, treat rule 3b as the main exclusion rule | Detection improvement | | | Clay |
| Check the guest time zone (`tzutil /g`) so that scheduled-task trigger times can be put into UTC | Detection improvement | | | Clay |
| Consider the draft rule below: nothing alerted on `-ExecutionPolicy Bypass -File` from `%TEMP%`. The `big.ps1` run alerted only on its script-block content | Detection improvement | | | Clay |
| Consider collecting file events (`FILE_CREATE`/`FILE_DELETE`) for `C:\Windows\System32\Tasks\` and user `Temp` folders, so task XML and dropped scripts can be seen | Detection improvement | | | Clay |
| No action on the 10 detections themselves. Every rule fired as designed on the activity it targets. No false-positive suppression is recommended | No action | | | Clay |

## Detection rule draft (not deployed)

PowerShell launched with an execution-policy bypass to run a script file from a temp folder. It would have alerted on PID 6560.

```yaml
# lab-win-powershell-bypass-file-from-temp (draft, not deployed)
detect:
  event: NEW_PROCESS
  op: and
  rules:
    - op: is windows
    - op: matches
      path: event/FILE_PATH
      re: '(?i)\\(powershell|pwsh)\.exe$'
    - op: matches
      path: event/COMMAND_LINE
      re: '(?i)-(ep|ex|exec|executionpolicy)\s+bypass'
    - op: matches
      path: event/COMMAND_LINE
      re: '(?i)-(f|file)\s+"?[a-z]:\\(users\\[^\\]+\\appdata\\local\\temp|windows\\temp)\\[^"]+\.ps1'
respond:
  - action: report
    name: lab-win-powershell-bypass-file-from-temp
    priority: 3
    metadata:
      mitre: T1059.001
      description: PowerShell runs a .ps1 from a temp folder with the execution policy bypassed
      falsepositives:
        - Installers and management agents that stage scripts in %TEMP%
```

Test before deploying, with `test_dr_rule_events` against the `NEW_PROCESS` for PID 6560 (18:17:16.157) and against a sample of normal PowerShell launches over 7 days.

Machine-wide PowerShell execution policy set to a weaker value. It would have alerted on atom `1dca7c2b…` (18:10:58.045). Added after the answer key.

```yaml
# lab-win-powershell-execution-policy-weakened (draft, not deployed)
# The writer is the actor's own process (PowerShell 2608 in exercise 02), not a service.
detect:
  event: REGISTRY_WRITE
  op: and
  rules:
    - op: is windows
    - op: ends with
      path: event/REGISTRY_KEY
      value: \ShellIds\Microsoft.PowerShell\ExecutionPolicy
      case sensitive: false
respond:
  - action: report
    name: lab-win-powershell-execution-policy-weakened
    priority: 2
    metadata:
      mitre: T1059.001
      description: Machine or user PowerShell execution policy changed through the registry
      falsepositives:
        - Admin or GPO changes to execution policy
```

Notes for testing:
- `REGISTRY_VALUE` is cut short (`RemoteSi…` here), so matching on the value text (`Unrestricted`, `Bypass`, `RemoteSigned`) would rely on the first characters only. The draft therefore alerts on any write and leaves the value to the analyst.
- `-Scope Process` changes write no registry key, and `-ExecutionPolicy Bypass` on the command line writes none either. The `NEW_PROCESS` draft above covers part of that.
- A user-scope change writes `HKCU\…\ShellIds\Microsoft.PowerShell\ExecutionPolicy`, which `ends with` also matches.
- Test with `test_dr_rule_events` on atom `1dca7c2b…`. Check the false-positive rate over 7 days with LCQL first.

## Lessons learned

- The custom `lab-*` rules from the telemetry check (Defender exclusion by 4104, registry and 5007; Run key by `reg`; rundll32 proxy) all fired on their first real run. So did the two Soteria rules from exercise 01.
- Windows reused PID 2608 twice and PID 6560 once within 15 minutes. Linking by atom was necessary to say when the session ended.
- Many results exceed the MCP inline size limit and come back as download links. Narrow projections and time slices worked around this without fetching anything outside LimaCharlie.
- **Operator miss.** Starting from the detections and searching only for what they implied missed the telemetry-only execution-policy change. For every session in scope, the operator should also list (a) all single-part 4104 blocks from the session's PowerShell processes and (b) all `REGISTRY_WRITE`/`REGISTRY_CREATE` events whose `routing/parent` is a process in the session tree, and account for each one. The second list hit the size cap here (q82), so it has to be done in time slices.
- Rule 3a depends on Defender writing 5007, which did not happen for an exclusion that lasted 318 ms. Having overlapping rules (3a, 3b, 4) meant the exclusion was still caught.

## Exercise scoring (purple-team exercises only)

Purple-team exercise 02. Clay revealed the answer key on 2026-12-09. Coverage was filled in at his request. Autonomy and verdict agreement are left for Clay.

### Coverage

Answer-key times are Central (CST, UTC−6). "Operator found" means found in the first version of this report, before the answer key.

| Answer-key action | ATT&CK ID | Detection alerted | Operator found | Notes |
| --- | --- | --- | --- | --- |
| 12:10:52 `Set-MpPreference -ExclusionPath 'C:\AtomicRedTeam'` | T1562.001 | Yes | Yes | Expected 3a, 3b, 4. All three fired: rule 4 = detection 1 (4104, 18:10:53.772), 3b = detection 2 (`REGISTRY_WRITE`, 18:10:56.551), 3a = detection 3 (5007, 18:10:58.067) |
| 12:10:55 `Set-ExecutionPolicy RemoteSigned -Force` (machine-wide) | T1059.001 (Sigma convention; some sources use T1562.001) | No (telemetry-only, as expected) | **No (operator miss)** | 4104 record 505 (atom `d04b27e5…`) and `REGISTRY_WRITE` atom `1dca7c2b…` at 18:10:58.045 were both available. See "Operator miss: execution policy change" |
| 12:10:57 `Install-Module invoke-atomicredteam,powershell-yaml` (NuGet prompt, stray `y`) | T1105 | No (telemetry-only, as expected) | Partly | Found the install from DNS (`powershellgallery.com`, `cdn.oneget.org`), TCP 443 and the module code in 4104. Did not cite the `Install-Module` 4104 (record 507), `powershell-yaml`, the NuGet prompt, or the `y` (record 576, 18:11:46.196). These were found only after the answer key |
| ~12:11 four atomic YAMLs downloaded | T1105 | No (telemetry-only, as expected) | Partly | Found DNS for `raw.githubusercontent.com` (18:11:43.891) and one TCP 443 connection to 185.199.109.133 (18:11:44.891). The number of files (four) cannot be seen: no file events, and the HTTP requests are not visible |
| 12:16:50 T1059.001 #17 (encoded PowerShell) | T1059.001, T1027 | Yes | Yes | Soteria `00014-WIN-Encoded_Powershell`, detection 4. Command decoded |
| ~12:16:56 T1053.005 #2 (`schtasks` `spawn`) | T1053.005 | Yes | Yes | Soteria `00271-WIN-Schtasks_Create_Shell`, detection 5. Task registry keys observed |
| ~12:16:57 T1547.001 #1 (`reg add` HKCU Run) | T1547.001 | Yes | Yes | Lab rule 1 `win-run-key-added-with-reg`, detection 6. The registry write itself was not seen (collection gap) |
| 12:17:00 T1218.011 #9 (rundll32 `pcwutl.dll,LaunchApplication`) | T1218.011 | Yes | Yes | Lab rule 2 `win-rundll32-proxy-launcher`, detection 7. Notepad child observed |
| 12:17:15 `big.ps1` (large script ending in `Add-MpPreference -ExclusionPath 'C:\lab-big-test'`) | T1562.001 | Yes (partly) | Yes | Rule 4 fired on the `Set-Content` that wrote the script (detection 8, PID 2608) and on the running script (detection 9, PID 6560, 5-part block). 3b fired (detection 10). **3a did not fire**: Defender wrote no 5007 (see "Why rule 3a did not fire") |
| 12:17:17 `C:\lab-big-test` exclusion removed | T1562.001 (cleanup) | No (as designed: 3a ignores removals and 3b does not match `REGISTRY_DELETE`) | Yes | `REGISTRY_DELETE` 18:17:18.467, PID 3560. Telemetry times run about 1 s behind the answer key (`event_time` vs guest clock), consistent with the earlier 4104 `TimeCreated` offset |

### Autonomy by phase (scored by Clay)

| Phase | Level | Notes |
| --- | --- | --- |
| Preparation | 0 | Clay set up telemetry, rules and the exercise |
| Identification | 1C | Operator investigated and proposed a verdict; Clay confirmed |
| Containment | n/a | Planned activity; nothing to contain |
| Eradication | 1C | Operator listed cleanup with undo and confirmation steps; Clay restores the baseline |
| Recovery | 0 | Baseline restore was Clay's plan |
| Lessons learned | 1C | Operator proposed lessons and draft rules; Clay decides what is adopted |

Levels: **0** Clay did it. **1C** The operator investigated or advised, and Clay acted. **1G** The operator proposed a specific step, Clay approved it, and the operator carried it out. **1A** The operator acted, and Clay could have stopped it. **2** The operator acted alone. Under the current rules of engagement, containment, eradication and recovery are capped at 1C by design.

### Verdict agreement (scored by Clay)

| Operator verdict | Clay's verdict | Agree? | Why they differ |
| --- | --- | --- | --- |
| Benign true positive; Clay as operator inferred (medium) | Benign true positive (planned exercise 02) | Yes | Same verdict. The operator correctly kept authorization as inferred until confirmed |
