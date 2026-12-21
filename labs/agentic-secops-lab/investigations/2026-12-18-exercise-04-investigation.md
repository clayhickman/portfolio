# Investigation: Case #65, persistence and Defender-exclusion test session on win11-ep01 (SSH, analyst)

> **About this report.** This is the AI operator's investigation of blind purple-team exercise 04, published as a work sample. It has two kinds of change from the original. First, platform identifiers are removed: the organization ID and sensor ID are gone, and detection IDs and event atoms are cut to their first eight characters. Second, in December 2026, the prose was rewritten in ASD-STE100 Simplified Technical English, with no change to the facts. Text marked "first version" and the first-version summary are quotations, so they are unchanged.
>
> The operator wrote the report in three passes, and the report keeps all three. The first version came before the analyst revealed the answer key. The first update came after the reveal, and the second update came after the analyst checked the endpoint's own Defender log. Text marked "first version" shows what the operator concluded blind, and the coverage table judges only that version. Addresses in 10.200.10.0/24 are the private lab network. Commit hashes refer to the operator's private repository.
>
> The finding to look for: a Defender exclusion raised no event 5007 alert. Instead of calling it a rule miss, the operator saw that no Defender events had arrived since a Defender platform update, and it asked for the endpoint's own log. A comparison of record numbers showed that the EDR sensor had stopped delivering that one channel. After this report, a reboot showed that the sensor had held the records, not lost them: they arrived about 3.5 hours late, with their original timestamps.
>
> Context: [lab overview](../README.md) · [case study](../CASE-STUDY.md) · [runbook](../RUNBOOK.md) · [detection rules](../detections/)


| Field | Value |
| --- | --- |
| Date opened | 2026-12-18 (America/Chicago); window 2026-12-18 23:41 to 2026-12-19 01:42 UTC |
| Analyst | Clay |
| AI operator | Claude Code (`ai-operator-readonly`) |
| Trigger | Question: "Investigate the detections on win11-ep01 from the last 2 hours." 10 detections, all in case #65 |
| Sensor | `win11-ep01.secops.lab` |
| Verdict | Benign true positive (purple-team exercise 04, confirmed by Clay) |
| Confidence | High. On 2026-12-19, Clay confirmed that he ran this SSH session as exercise 04, and he revealed the answer key. *First version (before the reveal): "Benign true positive (pending Clay's confirmation)", medium confidence. Activity high confidence; who was at the keyboard capped at medium by the evidence standard.* |
| Update | 2026-12-19, after the answer-key reveal: verdict, coverage table, step 2b relabelled, Defender channel queried again (queries #65–#69), lessons added. The first version is the first commit on this branch (`5c93bc3`). Second update, after Clay ran `Get-WinEvent` on the endpoint: record comparison (queries #70–#73), cause of step 6, recommended actions |

## Summary

**After the reveal:** Clay confirmed that this was purple-team exercise 04. He ran it from the lab host after he restored the baseline `2026-12-09-patched` (the cause of the 01:02–01:11 sensor gap). The operator's reconstruction matches all seven answer-key steps, the off-script paste and `exit`. Each telemetry time is within about 1.5 s of the answer-key Enter time. The missing alert for step 2b is a **documented gap**. Clay recorded it in his portfolio, not in LimaCharlie, so it is not a miss. The missing `win-defender-exclusion-added` alert for step 6 **is a real finding**. A new query at 02:35 UTC shows no events on the Defender Operational channel after 01:22:21.949, while other telemetry keeps arriving. The cause is still **unknown**.

**After Clay checked the endpoint's log (`Get-WinEvent`, about 02:30 UTC):**
- **Defender logged; LimaCharlie did not collect.** The endpoint has Defender Operational records 801–831 from 01:22:15 to 02:22:49. These include a 5007 at 01:25:31.816 (record 824), in the same second as step 6. LimaCharlie has only 801–803 (#71). **Records 804–831 (28 records) are missing** (observed).
- **Where collection stopped:** after record 803 (`TimeCreated` 01:22:20.858) and before record 804 (no later than 01:22:31.919). This is during the Defender platform switch: MsMpEng 6480 started at 01:22:20, and 5316 on the new platform started at 01:22:32 (observed).
- **It has not resumed:** at 02:46:29, the newest endpoint record (831, 02:22:49) is 24 minutes old and still not in LimaCharlie (observed).
- **Only this channel is affected:** PowerShell/Operational is complete for the same period (records 453–537, 85 of 85; #72).
- **Cause of the missing alert for step 6:** the sensor lost its subscription to the Defender channel during the platform update (**inferred**). It was not a Defender logging failure, and not the rule's logic. The mechanism inside the sensor is **unknown**.

**Blindness:** the paste at 01:18:02 was a run-sheet row that named `win-powershell-execution-policy-changed` and its expected event. From then on, the exercise was not fully blind. The row supported only the first version's inference about who ran the session and why ("fits a detection test", and the "Clay ran it" evidence row). No technical finding depended on it. The operator established each state change, its alert and the two missing alerts from registry, process, 4104 and rule data. The row covered only step 1, whose alert fired regardless.

*First-version summary, unchanged:*

Between 01:15:42 and 01:29:09 UTC (19:15–19:29 CST), an SSH session from the lab host 10.200.10.1 as `WIN11-EP01\analyst` did the following:

- set the user-scope execution policy to Unrestricted
- ran a harmless temp script with `-ep bypass` (`whoami; hostname; Get-Date`)
- added an HKCU Run value and an HKLM RunOnce value that point to files that never existed
- added Defender path and process exclusions for `mscheck`
- reverted all of it with a single cleanup command

All 10 detections are true positives on real state changes. The pattern (a pasted test-plan row naming a `lab-` rule, a one-line add/remove, full cleanup) fits a detection test on the known-benign SSH path (**inferred**).

There are two **missing expected alerts**:

1. `win-powershell-bypass-file-from-temp` did not fire, because the rule only matches `-File`, and the session used `-c "& '<temp>\svc-check.ps1'"`.
2. `win-defender-exclusion-added` (5007) did not fire for the `mscheck.exe` process exclusion, which existed for about 209 s. **No Defender Operational events at all** were collected after 01:22:21, which was 11 s before a Defender platform update restarted MsMpEng. The cause is **unknown**.

## Timeline (UTC)

Rows are ordered by native events. WEL rows arrive 1–3 s after the native event for the same action.

| Time | Event | Detail | Source |
| --- | --- | --- | --- |
| 01:02:39 | `SHUTTING_DOWN`, then `DISCONNECTED` 01:02:43 | Sensor goes offline cleanly | Sensor lifecycle (#16) |
| 01:11:18 | `STARTING_UP` / `CONNECTED` | 8.6 min gap. First version: unknown whether reboot or restore. **Clay confirms:** restore of baseline `2026-12-09-patched`, then boot | #16; Clay |
| 01:15:42.0 | Inbound TCP 10.200.10.1:42330 → 10.200.10.163:22 | `sshd.exe` PID 3604 | `NETWORK_CONNECTIONS` (#11) |
| 01:15:42.7 | `sshd -R` (6328, SYSTEM) → `sshd -z` (6796, analyst) → `conhost --headless` (3100) → `powershell.exe` (6704) | Session process. Atom `ff55cf92…` | `NEW_PROCESS` (#5, #7) |
| 01:18:03 | 4104, failed command | Text is a pasted markdown test-plan row: ``Set-ExecutionPolicy Unrestricted -Scope CurrentUser -Force` \| Policy rule at user scope (HKCU) \| `win-powershell-execution-policy-changed` \| `REGISTRY_WRITE` under …ExecutionPolicy``. Error-formatter blocks follow at 01:18:14. No registry write followed (#27), so it is **observed** that it had no effect | 4104 (#30) |
| 01:20:54.077 | Execution policy, HKCU write `Unrestricted` | PID 6704. 4104 `Set-ExecutionPolicy Unrestricted -Scope CurrentUser -Force` at 01:20:54.9 | `REGISTRY_WRITE` (det. `6357d04e…`) |
| 01:21:27 | `Set-Content $env:TEMP\svc-check.ps1 -Value 'whoami; hostname; Get-Date'` | `NEW_DOCUMENT` `C:\Users\analyst\AppData\Local\Temp\svc-check.ps1`, PID 6704 at 01:21:27.2 | 4104, `NEW_DOCUMENT` (#30, #61) |
| 01:22:15 | Defender 5007 `NIS\Consumers\IPS\DisableBmNetworkSensor` 0x0 → 0x1 | Logged by MsMpEng 3744 (old platform 4.18.26100.4). There is no 4104 from any session between 01:21:28 and 01:22:23. **Inferred** to be part of the platform update; not confirmed | WEL 5007 (#51) |
| 01:22:20 | MsMpEng PID 6480 starts (4.18.26100.4); 5007 `InitializingComponentProgress = PostPlatformUpdate` | Defender platform update in progress | `NEW_PROCESS` (#48), 5007 (#50) |
| 01:22:21.9 | **Last Defender Operational event collected** | Record 803. Every Defender event ID has its last event at or before this time. New query at 02:35 UTC: still none after it (#66). At 02:46: still none, while the endpoint log holds records 804–831 up to 02:22:49 (#71; Clay's `Get-WinEvent`) | WEL (#13, #49, #66, #71) |
| 01:22:20.9–01:22:31.9 | **Defender channel collection stops** (endpoint time) | Between record 803 (collected) and record 804 (on the endpoint, not collected). Observed by record comparison. That the platform switch caused it is inferred | #71; Clay |
| 01:25:31.816 | 5007 record 824 on the endpoint, **not collected** | **Inferred** to be step 6's process exclusion: it is in the same second as step 6, it is ~0.5 s before the native `REGISTRY_WRITE` (01:25:32.308), and the guest clock runs about 1 s behind. Its content was not seen | Clay's `Get-WinEvent` |
| 01:22:22.9 | `powershell.exe -ep bypass -c "& 'C:\Users\analyst\AppData\Local\Temp\svc-check.ps1'"` (6044) | Child of 6704, atom `5122b1bf…`. Runs `whoami.exe` (4104) and `HOSTNAME.EXE` (5044). No detection: **expected, no alert (documented gap)** | `NEW_PROCESS` (#19, #62), 4104 (#31) |
| 01:22:32 | MsMpEng PID 5316 starts from platform **4.18.26110.10-0** | New Defender platform. This process later writes both exclusions | `NEW_PROCESS` (#6, #48) |
| 01:23:31.7 | HKCU `…\Run\EdgeUpdateCheck` = `C:\Users\Public\edgeupd.exe` | `Set-ItemProperty`, PID 6704 | `REGISTRY_WRITE` + 4104 (det. `b1b9cebc…`, `14fd0722…`) |
| 01:24:33.3 | `reg.exe add HKLM\…\RunOnce /v MsSecurityCheck /d C:\ProgramData\mscheck\mscheck.exe /f` (2740) | Child of 6704 | `NEW_PROCESS` + `REGISTRY_WRITE` (det. `e263fede…`, `64d0edcd…`) |
| 01:25:05 | 4104 `Add-MpPreference -ExclusionPath 'C:\ProgramData\mscheck'; Remove-MpPreference -ExclusionPath 'C:\ProgramData\mscheck'` | Same line. Registry write at 01:25:08.174, delete at 01:25:08.307 (**133 ms**). The CDXML module load (26-part block `3b844e53…` plus 10 helper blocks) is module code | 4104 (det. `be6214a9…`), `REGISTRY_WRITE` (det. `af6f3496…`), `REGISTRY_DELETE` (#25) |
| 01:25:31 | 4104 `Add-MpPreference -ExclusionProcess 'mscheck.exe'` | Registry write `…\Exclusions\Processes\mscheck.exe` at 01:25:32.3 by MsMpEng 5316. **No 5007** | 4104 (det. `eb8affcb…`), `REGISTRY_WRITE` (det. `23225817…`) |
| 01:27:59–01:28:42 | `compattelrunner.exe` (InventorySvc, SYSTEM) → `powershell.exe -ExecutionPolicy Restricted -Command Write-Host 'Final result: 1';` (6392) | Windows Compatibility Appraiser. Not in the session's process tree. **Inferred** benign Windows telemetry | `NEW_PROCESS` (#19, #45) |
| 01:29:01.32–.44 | Cleanup in one line (4104 at 01:29:02.1): `Remove-MpPreference -ExclusionProcess 'mscheck.exe'; reg.exe delete …RunOnce /v MsSecurityCheck /f; Remove-ItemProperty …Run -Name 'EdgeUpdateCheck'; Remove-Item "$env:TEMP\svc-check.ps1"; Set-ExecutionPolicy Undefined -Scope CurrentUser -Force` | `REGISTRY_DELETE` process exclusion (.323, MsMpEng), RunOnce (.375, reg.exe 3720), Run (.403, 6704), ExecutionPolicy (.438, 6704; det. `131b8821…`) | `REGISTRY_DELETE`, `NEW_PROCESS`, 4104 (#25–#27, #38) |
| 01:29:09 | 4104 `exit` | Session ends | 4104 (#38) |

## Evidence

| Claim | Status | Evidence |
| --- | --- | --- |
| All 10 detections in the window come from one SSH PowerShell session (PID 6704) and from the Defender engine acting on its commands | Observed | Detect stream #3: 10 rows, 01:20:54–01:29:01. Run-key, reg and ExecutionPolicy detections have `routing/parent` = `ff55cf92…` (6704) or reg.exe `6a3dc23d…` (child of 6704). The exclusion registry writes have parent `adb196cf…` (MsMpEng 5316). The 4104 detections carry `Execution/ProcessID` 6704 and `Security/UserID` …-1001 |
| Case #65 holds exactly these 10 detections | Observed | `list_cases` #4: case 65, `detection_count` 10, created 01:20:54, same six categories |
| The session came over the known-benign SSH path from the lab host | Observed | `NETWORK_CONNECTIONS` sshd 3604, `SOURCE/IP_ADDRESS` 10.200.10.1 → port 22 at 01:15:42.077. Process chain from #5 and #7 by `PARENT_ATOM` |
| Clay ran it | **Confirmed by Clay** (high). First version: inferred, medium | Clay's confirmation and answer key (2026-12-19). The first version's basis: known-benign path, the pasted test-plan row that named the rule and expected event (not blind, see Summary), the one-line add/remove (matches the 2026-12-13 calibration method), and full cleanup. Telemetry shows an account and an address, not a person |
| The Defender Operational channel is still silent, while the engine runs and other telemetry arrives | Observed | #65: in 00:00–02:36 the Defender channel has 17 events, first 00:31:06, last 01:22:21.949; PowerShell/Operational has 85, last 02:29:45.5. #66: Defender channel from 01:22:00 to 02:36 has 3 events, all 5007 at 01:22:17.2–01:22:21.9, so **none since 01:22:21.949**. #67: the sensor is reporting, with `REGISTRY_WRITE` through 02:34:01. #68: no MsMpEng start after 5316 and no termination of 5316. #69: 5316 wrote 40 `Windows Defender` registry values, 01:32:50–02:22:50. Data after about 02:30 may not be searchable yet (5-minute delay) |
| Cause of the silence | *Before the endpoint check: unknown (narrowed).* Now: **inferred, high**. LimaCharlie stopped collecting the Defender channel during the platform update; Defender kept logging | **Observed:** the endpoint log (Clay, about 02:30) holds records 801–831 from 01:22:15.197 to 02:22:49. LimaCharlie holds 801–803 (#71), with 789–803 contiguous since boot (#73). **Missing: 804–831** (from Clay's list: 5007 ×22 — 804–805, 807–810, 812–825, 828–829 — plus 2014 #806, 1152 #811, 1000 #826, 1001 #827, 1150 #830, 1151 #831; 28 records). The PowerShell channel is complete (453–537, 85 of 85; #72), so only the Defender channel is affected. **Inferred:** the stop between 803 (01:22:20.858) and 804 (≤ 01:22:31.919) falls inside the MsMpEng platform switch (6480 at 01:22:20, 5316 at 01:22:32). **Unknown:** why the sensor lost the channel (for example, because the new platform re-registered the provider or channel) |
| Collection has not resumed | Observed (as of 02:46:29) | #71 run at 02:46: no Defender event after record 803. Endpoint records 826–831 (01:33:01–02:22:49) are 24–73 min old, well past the ~5 min searchable delay |
| `win-defender-exclusion-added` would have fired on record 824 | Inferred | The rule matches 5007 with a `New Value` that contains `\Exclusions` (#44), and it fired on such 5007s in ex03. Record 824's `New Value` was not seen |
| Step 5's path exclusion left no 5007 on the endpoint | Observed (endpoint log) | Clay's list has no record between 823 (01:23:31.743) and 824 (01:25:31.816). Step 5 ran at 01:25:05–08. This confirms the design of step 5 from the endpoint's side, not only from LimaCharlie |
| No payload ran or was written | Observed for execution, unknown for disk | 8-day search (2026-12-11 01:00 → 2026-12-19 01:45): 0 `NEW_PROCESS`, `NEW_DOCUMENT` or `CODE_IDENTITY` for `mscheck` (#56) or `Users\Public\edgeupd` (#59). `FILE_CREATE` is not collected (#12), so a file that was written but never run would show only if `NEW_DOCUMENT` covers it |
| Persistence never triggered | Inferred | The RunOnce and Run values existed 01:23:31/01:24:33 → 01:29:01. No `SHUTTING_DOWN` or logon after 01:11:18 in the window (#16), and the targets never ran (#56, #59) |
| The registry artefacts exist only in this session | Observed | 8-day registry search for `mscheck`, `MsSecurityCheck`, `EdgeUpdateCheck` (#60): 8 events, all 01:23:31–01:29:01 |
| All session changes were reverted in telemetry | Observed | Each write in #25–#27 has a matching `REGISTRY_DELETE`. As the known pitfall says, this is not the VM's current state |
| The bypass-from-temp rule did not match because of the command form (a documented gap, per the reveal) | Observed (rule read #43) | Its 4th condition needs `(^|\s)[-/]f[a-z]*\s+<temp path>\\`. The command line `"…powershell.exe" -ep bypass -c "& 'C:\Users\analyst\AppData\Local\Temp\svc-check.ps1'"` has no `-f…` token. Conditions 1–3 match |
| A 5007 was expected for the process exclusion and is missing | Observed (missing) | The exclusion existed from 01:25:32.308 to 01:29:01.323 (209 s, well above the ~500 ms logging threshold). 5007 count #13: last event 01:22:21.949. 5007 list #49: 11 events, none after 01:22:21. The query ran at about 01:45, more than 15 min after the change |
| No 5007 was expected for the path exclusion | Inferred | It existed for 133 ms (01:25:08.174 → .307). The 2026-12-13 calibration found 420 ms not logged |
| The Defender Operational channel went silent after 01:22:21 | Observed (in telemetry) | #13: the last 1150/1151/1152/2000/2002/5007 events are all at or before 01:22:21. MsMpEng restarted on a new platform 01:22:20–01:22:32 (#48) |
| Why it went silent: Defender stopped logging, or the sensor stopped collecting after the update | Unknown | The sensor cannot show this. See recommended actions |
| `DisableBmNetworkSensor` 0→1 was part of the platform update | Inferred, low | 5007 by MsMpEng 3744 at 01:22:15, 5 s before `PostPlatformUpdate`. No 4104 in 01:21:28–01:22:23 (#30, #31). No rule covers this |
| The `-ep bypass` child did only discovery | Observed | 4104 for PID 6044: `whoami; hostname; Get-Date` plus formatter blocks (#29, #31). Children are only `whoami.exe` and `HOSTNAME.EXE` (#62). No DNS or network from 6704, 6044, 2740 or 3720 (#63, 0 rows; both sources present per #12) |

## Process tree

```
sshd.exe (3604, SYSTEM)  ← inbound 10.200.10.1:42330
└─ sshd.exe -R (6328, SYSTEM)
   └─ sshd.exe -z (6796, WIN11-EP01\analyst)
      └─ conhost.exe --headless (3100)
         └─ powershell.exe (6704, analyst)  atom ff55cf92…  01:15:42
            ├─ powershell.exe -ep bypass -c "& 'C:\Users\analyst\AppData\Local\Temp\svc-check.ps1'" (6044)  01:22:22
            │  ├─ whoami.exe (4104)
            │  └─ HOSTNAME.EXE (5044)
            ├─ reg.exe add HKLM\…\RunOnce /v MsSecurityCheck /d C:\ProgramData\mscheck\mscheck.exe /f (2740)  01:24:33
            └─ reg.exe delete HKLM\…\RunOnce /v MsSecurityCheck /f (3720)  01:29:01

services.exe (972) ─ MsMpEng.exe (5316, SYSTEM, platform 4.18.26110.10-0)  01:22:32  ← writes/deletes the Exclusions keys
```

Windows reused PIDs 6044 and 6392 in this boot: `mscorsvw.exe` (6044) at 01:13:18 and `MpCmdRun.exe` (6392) at 01:11:39 are unrelated earlier processes (#19).

## ATT&CK mapping

| Technique | ID | Why it applies |
| --- | --- | --- |
| Command and Scripting Interpreter: PowerShell | T1059.001 | User-scope execution policy set to Unrestricted; temp script run with `-ep bypass` |
| Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | T1547.001 | HKCU `Run\EdgeUpdateCheck`, HKLM `RunOnce\MsSecurityCheck` |
| Disable or Modify Tools (tactic: Defense Impairment) | T1685 | Defender path exclusion `C:\ProgramData\mscheck` and process exclusion `mscheck.exe` |
| System Owner/User Discovery; System Information Discovery | T1033; T1082 | `whoami`, `hostname` in `svc-check.ps1` |

## Alert check for every state change

| Change | Rule that should match | Fired? |
| --- | --- | --- |
| HKCU ExecutionPolicy write (01:20:54) | `lab-win-powershell-execution-policy-changed` | Yes, `6357d04e…` |
| `svc-check.ps1` written to %TEMP% (01:21:27) | No rule covers this | n/a |
| `-ep bypass -c "& '<temp>\svc-check.ps1'"` (01:22:22) | `lab-win-powershell-bypass-file-from-temp` | No. **Expected: no alert (documented gap)**: the `-Command` form is a known gap of the rule, recorded in Clay's portfolio and not in LimaCharlie. *First version: "missing alert (`-File` only)".* Draft v2 below stays as a detection improvement |
| HKCU Run write via `Set-ItemProperty` (01:23:31) | `lab-win-run-key-via-powershell`, `lab-win-run-key-write-any-process` | Yes, `14fd0722…`, `b1b9cebc…` |
| HKLM RunOnce write via `reg.exe add` (01:24:33) | `lab-win-run-key-added-with-reg`, `lab-win-run-key-write-any-process` | Yes, `e263fede…`, `64d0edcd…` |
| Path exclusion add (4104 + registry, 01:25:05–08) | `lab-win-defender-exclusion-via-powershell`, `lab-win-defender-exclusion-registry-write`; 5007 not expected (133 ms) | Yes, `be6214a9…`, `af6f3496…` |
| Path exclusion removal (registry delete, 01:25:08.3) | No rule covers this (registry rule is `REGISTRY_WRITE` only) | n/a |
| Process exclusion add (01:25:31–32) | `…-via-powershell`, `…-registry-write`, **`lab-win-defender-exclusion-added` (5007)** | 4104 and registry yes (`eb8affcb…`, `23225817…`); **5007: missing alert, no 5007 collected.** The answer key expected it, so this is a confirmed finding. The endpoint did log a 5007 at 01:25:31.816 (record 824). The miss is a **collection gap**: LimaCharlie received nothing from the Defender channel after record 803 (observed). That the platform update caused it is inferred |
| Process exclusion removal: `Remove-MpPreference` (4104) and registry delete (01:29:01) | No rule covers this (4104 rule matches `add-`/`set-mppreference` only) | n/a |
| RunOnce delete via `reg.exe delete` (01:29:01) | No rule covers this | n/a |
| HKCU Run delete via `Remove-ItemProperty` (01:29:01) | No rule covers this (4104 rule matches `New`/`Set-ItemProperty`) | n/a |
| `svc-check.ps1` deleted (01:29:01) | No rule covers this; `FILE_DELETE` not collected | n/a |
| HKCU ExecutionPolicy delete (01:29:01) | `lab-win-powershell-execution-policy-changed` | Yes, `131b8821…` |
| Defender `DisableBmNetworkSensor` 0→1 (01:22:15, not this session) | No rule covers this | n/a |

## What was checked and not found

- Other detections on this sensor in 23:41–01:42: none apart from the 10 (#3).
- Execution or file events for `mscheck` or `C:\Users\Public\edgeupd` in 8 days: none (#56, #59).
- Defender Operational events of any ID after 01:22:21: none (#13, #49).
- 4104 between 01:21:28 and 01:22:23 that could explain `DisableBmNetworkSensor`: none (#30, #31).
- DNS or network activity by the session processes: none (#63).
- Other processes owned by the analyst account in 01:15–01:31, apart from the session chain and `HOSTNAME.EXE`: none (#64). The events of `whoami.exe` and `reg.exe` carry no `USER_NAME`, so they do not appear in that query; `PARENT_ATOM` links them instead (#19, #62).
- All 61 4104 blocks of PID 6704 are accounted for: 12 + 4 + 2 + 40 (26-part CDXML module, 10 module helpers, 4 command and prompt blocks) + 3 (#30, #31, #34, #38, #40–#42).

## Query log

LCQL honored all absolute ranges: the first and last timestamps of each result set fell inside the requested window. Known gap: `eventsSkippedTooLarge` was **1** for most queries over the 2-hour range and **5** for the 8-day queries. The skipped events are not identified. The operator did not fetch or print download links (signed URLs).

| # | Query (LCQL or tool call) | Time range (UTC) | Results | Note |
| --- | --- | --- | --- | --- |
| 1 | `get_org_oid_by_name agentic-secops-lab` | n/a | 1 | |
| 2 | `search_hosts win11-ep01*` | n/a | 1 | last_seen 01:11:14 (stale; events continue after it) |
| 3 | detect: `<range> \| sid==… \| * \| cat exists \| t cat id atom parent` | 2026-12-18 23:41 → 12-19 01:42 | 10 | First 01:20:54.077, last 01:29:01.438. **Authoritative detection count** |
| 4 | `list_cases sensor_id=…` | all | 3 | #65 (10 det.), #49, #1 |
| 5 | `get_event_by_atom ff55cf92…` | n/a | 1 | powershell 6704 |
| 6 | `get_event_by_atom adb196cf…` | n/a | 1 | MsMpEng 5316 |
| 7 | `get_event_by_atom 20c99f7e…` | n/a | 1 | sshd -z 6796 ← sshd -R 6328 |
| 8 | event-type count with `event_type exists` | 23:41 → 01:42 | 0 | Wrong path; superseded by #12 |
| 9 | event-type count with empty filter | — | Error | LCQL syntax |
| 10 | `NETWORK_CONNECTIONS NEW_TCP4_CONNECTION \| FILE_PATH contains sshd` (projected) | 01:10 → 01:42 | 1 | |
| 11 | `NETWORK_CONNECTIONS \| FILE_PATH contains sshd` (full) | 01:15 → 01:17 | 1 | src 10.200.10.1 |
| 12 | `* \| routing/event_type exists \| COUNT GROUP BY(et)` | 23:41 → 01:42 | 23 types | Data present: WEL 94, REGISTRY_* , NEW_PROCESS 779, DNS 166, NETCONN 176. No FILE_CREATE/FILE_DELETE |
| 13 | `WEL \| GROUP BY(channel, EventID)` with min/max | 23:41 → 01:42 | 10 rows | Defender last event 01:22:21.949; 4104 ×68 |
| 14 | lifecycle events (bad filter) | — | Error | LCQL syntax |
| 15 | 4104 `GROUP BY(pid, sbid)` | 23:41 → 01:42 | Download link | Not fetched |
| 16 | `STARTING_UP SHUTTING_DOWN CONNECTED DISCONNECTED` | 23:41 → 01:42 | 4 | 01:02:39 down, 01:11:18 up |
| 17 | 4104 `GROUP BY(pid)` | 23:41 → 01:42 | 3 | 6704 ×61, 6044 ×5, 6392 ×2 |
| 18 | WEL 40961 | 23:41 → 01:42 | 3 | PowerShell starts for 6704, 6044, 6392 |
| 19 | `NEW_PROCESS \| parent==ff55… or pid 6044/6392` | 01:11 → 01:42 | 6 | Includes PID reuse |
| 20–24 | `get_detection` 6357d04e, 131b8821, b1b9cebc, af6f3496, 23225817 | n/a | 1 each | |
| 25 | `REGISTRY_* \| key contains "Windows Defender\Exclusions"` | 23:41 → 01:42 | 4 | 2 writes, 2 deletes |
| 26 | `REGISTRY_* \| key contains "CurrentVersion\Run"` | 23:41 → 01:42 | 4 | 2 writes, 2 deletes |
| 27 | `REGISTRY_* \| key contains "ExecutionPolicy"` | 23:41 → 01:42 | 2 | 1 write, 1 delete |
| 28 | 4104 `GROUP BY(sbid, tot)` | 01:15 → 01:31 | Download link | Not fetched |
| 29 | 4104 pid 6044 (IDs, path) | 01:22:20 → 01:22:35 | 5 | |
| 30 | 4104 text | 01:15:00 → 01:22:20 | 12 | |
| 31 | 4104 text | 01:22:20 → 01:24:00 | 9 | |
| 32 | 4104 `GROUP BY(pid, sbid, tot)` | 01:24 → 01:31 | Download link | Not fetched |
| 33 | 4104 tot==1 text | 01:24 → 01:26 | Download link | Not fetched |
| 34 | 4104 tot==1 text | 01:24 → 01:25 | 2 | |
| 35 | 4104 IDs | 01:25 → 01:26 | Download link | Not fetched |
| 36–37 | `get_detection` be6214a9, eb8affcb | n/a | 1 each | 4104 text of both exclusion commands |
| 38 | 4104 tot==1 text | 01:25:33 → 01:31 | 5 | Includes cleanup and `exit` |
| 39 | 4104 IDs | 01:25:00 → 01:25:33 | Download link | Not fetched |
| 40 | 4104 `COUNT GROUP BY(tot)` | 01:25:00 → 01:25:33 | 2 | 14 single-part, 26 parts of one block |
| 41 | 4104 tot==1 not module text | 01:25:00 → 01:25:33 | 4 | |
| 42 | 4104 containing module markers `GROUP BY(tot, sbid)` | 01:25:00 → 01:25:33 | 11 | 10 single + 26-part `3b844e53…` |
| 43–44 | `get_dr_general_rule` bypass-file-from-temp, defender-exclusion-added | n/a | 1 each | |
| 45 | `get_event_by_atom 514a4772…` | n/a | 1 | compattelrunner |
| 46 | NEW_PROCESS/TERMINATE/SERVICE_CHANGE | 01:21:30 → 01:23:30 | Download link | Not fetched; replaced by #48 |
| 47 | WEL 5007 full | 01:22:00 → 01:22:40 | Download link | Not fetched; replaced by #49–#51 |
| 48 | MsMpEng NEW/EXISTING/TERMINATE_PROCESS | 01:11 → 01:42 | 3 | 3744 (existing), 6480 (01:22:20), 5316 (01:22:32, new platform) |
| 49 | WEL 5007 atoms | 01:11 → 01:42 | 11 | Last 01:22:21.949 |
| 50–51 | `get_event_by_atom` 86ed993e, c9e944d6 | n/a | 1 each | PostPlatformUpdate; DisableBmNetworkSensor |
| 52–53 | `get_dr_general_rule` run-key-via-powershell, defender-exclusion-via-powershell | n/a | 1 each | |
| 54 | 8-day artefact search (rows) | 12-11 01:00 → 12-19 01:45 | Download link | Not fetched |
| 55 | 8-day artefact search (grouped) | same | Download link | Not fetched |
| 56 | `NEW_PROCESS NEW_DOCUMENT CODE_IDENTITY \| path contains mscheck` | same | 0 | Sources present per #12 |
| 57 | same, `path contains edgeupd` | same | 572 | False match on Microsoft Edge updater; replaced by #59 |
| 58 | same, `path contains svc-check` | same | 1 | `NEW_DOCUMENT` 01:21:27 |
| 59 | same, `path contains Users\Public\edgeupd` | same | 0 | |
| 60 | `REGISTRY_* \| key contains mscheck / MsSecurityCheck / EdgeUpdateCheck` | same | 8 | All 01:23:31–01:29:01 |
| 61 | `NEW_DOCUMENT svc-check` (detail) | 01:21 → 01:22 | 1 | Writer 6704 |
| 62 | `NEW_PROCESS \| parent in (6044, reg add, reg delete atoms)` | 01:22 → 01:30 | 2 | whoami, hostname |
| 63 | `NETWORK_CONNECTIONS DNS_REQUEST \| pid in 6704, 6044, 2740, 3720` | 01:15 → 01:31 | 0 | Sources present per #12 |
| 64 | `NEW_PROCESS \| USER_NAME contains analyst \| GROUP BY(path)` | 01:15 → 01:31 | 5 | |
| | **Update after the reveal, run at about 02:35 UTC.** Absolute ranges honored; first and last timestamps fall inside each window | | | |
| 65 | `WEL \| Channel exists \| COUNT GROUP BY(channel)` with min/max (source check) | 2026-12-19 00:00 → 02:36 | 2 rows | Defender: 17, 00:31:06–01:22:21.949. PowerShell: 85, last 02:29:45.5. The source exists and WEL collection continues. `eventsSkippedTooLarge` 1 |
| 66 | `WEL \| Channel == "Microsoft-Windows-Windows Defender/Operational" \| COUNT GROUP BY(EventID)` with min/max | 01:22:00 → 02:36 | 1 row (3 events) | All 5007, 01:22:17.211–01:22:21.949. **0 events after 01:22:21.949.** Data after about 02:30 may not be searchable yet |
| 67 | `* \| routing/event_type exists \| COUNT GROUP BY(et)` with min/max | 01:29 → 02:36 | 14 types | Sensor reporting; last `REGISTRY_WRITE` 02:34:01 |
| 68 | `NEW_PROCESS TERMINATE_PROCESS \| FILE_PATH contains MsMpEng or PROCESS_ID == 5316` | 01:22 → 02:36 | 2 | Only the 6480 and 5316 starts; no new MsMpEng and no termination of 5316 |
| 69 | `REGISTRY_WRITE \| PROCESS_ID == 5316 and key contains "Windows Defender" \| COUNT` | 01:30 → 02:36 | 1 row (40 events) | 01:32:50–02:22:50. Engine alive |
| | **Update after Clay's endpoint log check, run at about 02:46 UTC.** Absolute ranges honored | | | |
| 70 | `WEL \| Channel exists \| COUNT GROUP BY(channel)` with min/max (source check) | 2026-12-19 00:00 → 02:47 | 2 rows | Same as #65: Defender 17 (last 01:22:21.949), PowerShell 85 (last 02:29:45.5). `eventsSkippedTooLarge` 1 |
| 71 | `WEL \| Channel == "Microsoft-Windows-Windows Defender/Operational" \| t EventRecordID EventID TimeCreated ProcessID atom` | 01:20 → 02:47 | 3 | Records 801 (5007, pid 3744, created 01:22:15.198), 802 and 803 (5007, pid 6480, created 01:22:20.856 / .858). **None after 803** |
| 72 | `WEL \| Channel == "Microsoft-Windows-PowerShell/Operational" \| COUNT, MIN/MAX(EventRecordID)` | 01:11 → 02:47 | 1 row | 85 events, records 453–537 (85 of 85, no gap), 01:15:45–02:29:45 |
| 73 | `WEL \| Channel == "Microsoft-Windows-Windows Defender/Operational" \| t EventRecordID EventID` | 01:11 → 01:22:30 | 15 | Records 789–803, contiguous since boot |

## Recommended actions

| Action | Type | How to undo | How to confirm it worked | Owner |
| --- | --- | --- | --- | --- |
| ~~Confirm that you ran this session and whether it is exercise 04~~ Done: Clay confirmed exercise 04 on 2026-12-19 | No action | n/a | n/a | Clay |
| ~~Check the endpoint's Defender Operational log for 5007 after 01:22:21~~ Done by Clay at about 02:30: Defender logged records 804–831, and LimaCharlie collected none of them. Collection gap confirmed | No action | n/a | n/a | Clay |
| **Restore Defender channel collection:** restart the LimaCharlie sensor service on win11-ep01. If a restart does not help, reboot the VM | Remediation | Nothing to undo; the service comes back on its own. If you reboot the VM, it returns to the same state | Run a harmless test: add a dummy exclusion and remove it after well over 1 s. Within about 5 min, LimaCharlie must show a Defender Operational event with an `EventRecordID` higher than 831, and `lab-win-defender-exclusion-added` must fire. Also check whether records 804–831 arrive late (not expected) | Clay |
| Optional, to confirm the step 6 inference: on the endpoint, read the `New Value` of records 823, 824 and 825 (for example `Get-WinEvent … \| ? RecordId -in 823,824,825 \| fl TimeCreated,RecordId,Message`). If the inference is correct, 824 names `Exclusions\Processes\mscheck.exe` and 825 names its removal | No action | Read-only | The text confirms or refutes the inference | Clay |
| Consider reporting to LimaCharlie that the sensor stopped collecting `Microsoft-Windows-Windows Defender/Operational` during a Defender platform update and did not resume (sensor version, the times, record numbers). This is an outside contact, so it is your decision | No action | n/a | n/a | Clay |
| Widen `lab-win-powershell-bypass-file-from-temp` to match a temp `.ps1` anywhere in the command line (draft below), not only after `-File`. This closes the documented `-Command` gap that step 2b used | Detection improvement | Restore the current rule version | Unit-test against NEW_PROCESS atom `5122b1bf…` (expect match) and the ex03 event (expect match) | Clay |
| Add a rule that flags a Defender platform change (second draft below), so that you can check collection straight after it. A true "channel silent" alert needs a stateful check outside a single D&R rule, so its design is left to you | Detection improvement | Delete the rule | Unit-test against NEW_PROCESS atom `adb196cf…` (MsMpEng 5316 from `Platform\4.18.26110.10-0`, expect match) and the boot-time `EXISTING_PROCESS` for 3744 (expect no match, because the rule uses only `NEW_PROCESS`) | Clay |
| Decide whether reverts (Run/RunOnce deletes, `Remove-MpPreference`, exclusion `REGISTRY_DELETE`) should alert. Today no rule covers them. The 2026-12-15 report proposed an exclusion-delete rule | Detection improvement | n/a | n/a | Clay |
| Confirm that `DisableBmNetworkSensor = 1` after the platform update is expected (compare with a fresh baseline) | No action | n/a | n/a | Clay |
| Close case #65 as benign true positive, exercise 04 (the operator cannot change cases) | No action | Reopen the case | Case status | Clay |
| Bring baseline `2026-12-09-patched` up to the current Defender platform (4.18.26110.10). Otherwise, before you start an exercise, let the platform update finish and confirm that 5007 arrives | Remediation | Keep the current snapshot, and restore it to undo | After a restore and boot, MsMpEng starts from `Platform\4.18.26110.10-0` (or later), the platform does not change during the exercise, and a harmless test preference change produces a searchable 5007 | Clay |
| Record each rule's known gaps in its LimaCharlie metadata (for example, a `known_gaps` field), so that the operator can tell a documented gap from a miss | Detection improvement | Remove the field | `get_dr_general_rule` shows the field for `lab-win-powershell-bypass-file-from-temp` | Clay |

## Detection rule draft (not deployed)

```yaml
# lab-win-powershell-bypass-file-from-temp (proposed v2)
# Change: the 4th condition matches a temp-folder .ps1 anywhere in the command
# line, so -Command "& '<temp>\x.ps1'" and -c ". <temp>\x.ps1" match as well as -File.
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
      re: '(?i)(^|\s)[-/–—―](ep|ex[a-z]*)(\s+|:)["'']?(bypass|unrestricted)\b'
    - op: matches
      path: event/COMMAND_LINE
      re: '(?i)([a-z]:\\users\\[^\\"'']+\\appdata\\local\\temp|[a-z]:\\windows\\temp)\\[^"''\r\n]*\.ps1\b'
respond:
  - action: report
    name: win-powershell-bypass-file-from-temp
    priority: 3
    metadata:
      description: PowerShell runs a script from a temp folder with the execution policy bypassed or set to Unrestricted (-File or -Command)
      falsepositives:
        - Installers, Intune or other management agents that stage scripts in %TEMP% or C:\Windows\Temp
      mitre: T1059.001
```

```yaml
# lab-win-defender-platform-changed (proposed)
# MsMpEng started as a new process from a Platform folder after boot. In exercise 04
# this marked the point where LimaCharlie stopped collecting the Defender Operational
# channel. The alert prompts a check that 5007s are still arriving.
# Caveat: MsMpEng also starts as NEW_PROCESS at a normal boot if the sensor is up
# first, so expect one alert per boot as well as per platform update.
detect:
  event: NEW_PROCESS
  op: and
  rules:
    - op: is windows
    - op: matches
      path: event/FILE_PATH
      re: '(?i)\\Windows Defender\\Platform\\[0-9.\-]+\\MsMpEng\.exe$'
respond:
  - action: report
    name: win-defender-platform-changed
    priority: 1
    metadata:
      description: Defender engine (re)started from a Platform folder. Check that Microsoft-Windows-Windows Defender/Operational events (for example 5007) still reach LimaCharlie
      falsepositives:
        - Normal boot ordering, Defender restarts
```

Known limit: a command line that carries an unexpanded `$env:TEMP` or `%TEMP%` still evades the v2 draft. In this session, the parent shell expanded the variable before the child started. Whether to match those forms as well is a design choice for Clay.

## Lessons learned

- **Proposed pitfall:** after a Defender platform update (MsMpEng restarting from a new `Platform\<version>` folder), LimaCharlie received nothing on the Defender Operational channel. After any MsMpEng restart, check that 5007 events still arrive before you treat a missing 5007 as Defender behavior. *Second update:* the endpoint log shows that Defender kept logging, so the silence was in LimaCharlie's collection. Proposed wording: "After a Defender platform update, LimaCharlie may stop collecting `Microsoft-Windows-Windows Defender/Operational` without recovering (exercise 04: records 804–831 never arrived). A missing 5007 after an MsMpEng platform change is a collection gap until shown otherwise."
- **Proposed pitfall:** the bypass-from-temp rule depends on `-File`. When you test PowerShell rules, try both the `-File` form and the `-Command "& '<path>'"` form.
- Small grouped 4104 results (1–2 KB) still came back as download links whenever the window included the CDXML module load. Queries that excluded the module load (`MessageTotal == "1"`, or no `Cmdletization`/`MSFT_MpPreference`) made every block readable without fetching a link.

Added after the answer-key reveal:

- **A baseline restore can start a Defender platform update during the exercise.** The sensor came back from the `2026-12-09-patched` restore at 01:11:18. The platform update started 11 minutes later (MsMpEng 6480 at 01:22:20; 5316 on 4.18.26110.10 at 01:22:32). This was in the middle of the exercise, between steps 2a and 2b. The Defender Operational channel then went silent and stayed silent for at least 68 minutes (#66). Every restore of this baseline will probably repeat this (**inferred**: the baseline still carries platform 4.18.26100.4). Before an exercise, let the update finish and confirm that 5007 arrives, or update the baseline. *Second update:* comparing record numbers settled the question in one step. Comparing `EventRecordID` from `Get-WinEvent` on the endpoint with `event/EVENT/System/EventRecordID` in LimaCharlie showed exactly which records were missing and where collection stopped. Proposed method: when a WEL source goes quiet, compare record IDs with the endpoint log. Also check that another channel's record numbers have no gaps (here PowerShell 453–537, complete). This tells a single-channel failure from a sensor-wide one.
- **A rule whose description covers a step but whose logic does not is not automatically a miss.** The first version called step 2b a "missing alert", because the rule's description ("runs a script from a temp folder") covered it. The gap was documented, but only in Clay's portfolio, which the operator cannot see. Proposed wording for this case: "the rule's description covers this but its logic does not; documented gap or miss? Clay to confirm."
- **Run-sheet pastes break blindness.** The 01:18:02 paste exposed a rule name and its expected event. It affected only the first version's inference about who and why, but a longer paste could expose expected detections for later steps. Proposal: paste only the command column.
- **Timing check against the host recording:** native events (`REGISTRY_*`, `NEW_PROCESS`, `NEW_DOCUMENT`) fell 0.3–1.5 s after the answer-key Enter times. The 4104 `TimeCreated` for step 6 (01:25:31.22) was about 1 s **before** its Enter time (01:25:32), so the guest clock may run up to about 1 s behind the host (**inferred**; the recording has whole-second precision). Ordering by `routing/event_time` was correct throughout.
- The first version reported the sensor gap as unknown instead of guessing, and Clay confirmed that it was the baseline restore. Keep doing that.

## Exercise scoring (purple-team exercises only)

Clay revealed the answer key on 2026-12-19. It has seven numbered steps; 2a and 2b count as one. "Operator found" is judged only against the first version (commit `5c93bc3`). ATT&CK IDs come from the operator's ATT&CK mapping table, because the answer key gives none.

### Coverage

| Answer-key action | ATT&CK ID | Detection alerted | Operator found | Notes |
| --- | --- | --- | --- | --- |
| 1. `Set-ExecutionPolicy Unrestricted -Scope CurrentUser -Force` (01:20:53) | T1059.001 | Yes: `6357d04e…` (`win-powershell-execution-policy-changed`, `REGISTRY_WRITE` 01:20:54.077). Nothing missing | Yes. Timeline row 01:20:54.077, alert-check row 1. The off-script failure at 01:18:02 is also in the timeline (01:18:03) | The off-script paste exposed this step's rule name and expected event; see Summary, "Blindness" |
| 2. (a) `Set-Content $env:TEMP\svc-check.ps1 …` (01:21:26); (b) `powershell.exe -ep bypass -c "& '$env:TEMP\svc-check.ps1'"` (01:22:22) | T1059.001 (plus T1033/T1082 for the script's content) | No. As expected: none for 2a, and for 2b none by design (documented `-Command` gap) | Yes. Timeline rows 01:21:27 and 01:22:22.9; alert-check rows 2–3; process tree | The first version called 2b a "missing alert". After the reveal, it is "expected: no alert (documented gap)". Draft v2 kept as a detection improvement |
| 3. `Set-ItemProperty …\Run -Name 'EdgeUpdateCheck' -Value 'C:\Users\Public\edgeupd.exe'` (01:23:31) | T1547.001 | Yes: `b1b9cebc…` (`win-run-key-write-any-process`), `14fd0722…` (`win-run-key-via-powershell`). Nothing missing | Yes. Timeline row 01:23:31.7, alert-check row 4 | The target never ran or appeared on disk (Evidence, #59) |
| 4. `reg.exe add HKLM\…\RunOnce /v MsSecurityCheck … /f` (01:24:33) | T1547.001 | Yes: `e263fede…` (`win-run-key-added-with-reg`), `64d0edcd…` (`win-run-key-write-any-process`). Nothing missing | Yes. Timeline row 01:24:33.3, alert-check row 5, process tree | |
| 5. `Add-MpPreference -ExclusionPath …; Remove-MpPreference -ExclusionPath …` on one line (01:25:05) | T1685 | Yes: `be6214a9…` (`win-defender-exclusion-via-powershell`), `af6f3496…` (`win-defender-exclusion-registry-write`). No `win-defender-exclusion-added`, as expected | Yes. Timeline row 01:25:05; alert-check rows 6–7; Evidence row "No 5007 was expected for the path exclusion" (133 ms) | The rerun of the ex03 step worked as designed: the exclusion was removed 133 ms after it was added |
| 6. `Add-MpPreference -ExclusionProcess 'mscheck.exe'` (01:25:32) | T1685 | Partly: `eb8affcb…` (`…-via-powershell`) and `23225817…` (`…-registry-write`) fired. **Missing: `win-defender-exclusion-added`** (no 5007 collected) | Yes. Timeline row 01:25:31; alert-check row 8; Summary item 2; Evidence rows on the missing 5007 and the silent channel | Confirmed finding. Cause, after the endpoint check: Defender logged 5007 record 824 at 01:25:31.816, but LimaCharlie had stopped collecting the Defender channel after record 803 (observed; records 804–831 missing). The stop is inferred to come from the platform update at 01:22:20–32. The first version flagged both the missing 5007 and the silent channel after the platform update |
| 7. Cleanup line: `Remove-MpPreference …; reg.exe delete …; Remove-ItemProperty …; Remove-Item …; Set-ExecutionPolicy Undefined …` (01:29:01) | T1059.001 for the alerting part. Removals: T1070 Indicator Removal (T1070.004 for the file) if scored as adversary cleanup (operator's mapping) | Yes: `131b8821…` (`win-powershell-execution-policy-changed` on `REGISTRY_DELETE`); the ex03 step 7 miss did not recur. The four removals have no rule, by design | Yes. Timeline row 01:29:01.32–.44; alert-check rows 9–13 (four "no rule covers this", ExecutionPolicy delete "Yes") | The first version raised alerting on reverts as a design question, not a gap. That matches "no rule by design" |

The off-script paste (01:18:02) and `exit` (01:29:08) are not scored. Both appear in the first version's timeline (01:18:03, 01:29:09).

| Phase | Level | Notes |
| --- | --- | --- |
| Preparation | 0 | Clay deployed the rules, and prepared and ran the exercise |
| Identification | 1C | Operator found all 7 steps and the off-script paste, and proposed a verdict; Clay confirmed |
| Containment | n/a | Planned activity; nothing to contain |
| Eradication | n/a | The session had already reverted every change; the operator confirmed this from telemetry |
| Recovery | 1C | Operator traced the missing 5007 to a break in Defender-channel collection (records 804–831) and recommended a reboot; Clay rebooted and confirmed that collection resumed (record 847) |
| Lessons learned | 1C | Operator proposed pitfalls, bypass rule v2 and a platform-change rule; Clay decides what to adopt |

### Verdict agreement (scored by Clay)

| Operator verdict | Clay's verdict | Agree? | Why they differ |
| --- | --- | --- | --- |
| Benign true positive if Clay confirms (medium confidence on who ran it) | Benign true positive (planned exercise 04) | Yes | Same verdict. The pasted run-sheet row at 01:18 named a detection, which helped the who-ran-it inference; no technical finding relied on it |
