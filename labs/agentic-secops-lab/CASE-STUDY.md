# Case study: a human-led SOC with a read-only AI operator

*Agentic SecOps Lab, December 2026 (updated 21 December). A five-minute read. The [lab overview](./README.md) has the one-page summary and the [build runbook](./RUNBOOK.md) the full detail.*

## The question

AI agents are arriving in security operations. Can one investigate real endpoint telemetry well enough to help an analyst, without being trusted to change anything, and how would you measure whether it does?

## What I built

A small virtual SOC on a Linux laptop, built and run by me:

- **A monitored Windows 11 endpoint** on KVM/libvirt, on a segmented network that reaches the internet only through a VPN kill switch, with scripted baselines so every exercise starts from a known state.
- **LimaCharlie EDR** collecting process, network, DNS and registry events, plus the Defender and PowerShell event logs with script block logging.
- **Ten custom detection rules**, mapped to MITRE ATT&CK and kept as [detection-as-code](./detections/) with unit tests and Sigma versions for Splunk and Elastic, checked by CI on every change.
- **An AI operator** (Claude Code with LimaCharlie's MCP server) that investigates and recommends but cannot act. Three independent guardrail layers enforce that, and a live test proves it.
- **Automated first-pass triage.** A systemd timer hands every new or grown alert case to a headless, read-only AI pass with turn and cost limits, which returns escalate, known-benign or inconclusive. I close every case.
- **Blind purple-team exercises.** I run an attack sequence from a private answer key, the operator investigates what it can see, and then I score the run.

```mermaid
flowchart LR
    A["Analyst runs attack<br/>(Atomic Red Team,<br/>private answer key)"] --> E["win11-ep01<br/>Windows 11 + EDR sensor"]
    E --> L["LimaCharlie<br/>telemetry + detections"]
    L --> O["AI operator<br/>read-only investigation"]
    O --> R["Report: verdict, evidence,<br/>query log, recommendations"]
    R --> S["Analyst scores it against<br/>the answer key"]
    S --> D["New telemetry, rules<br/>and operator rules"]
    D --> E
```

## Results so far

Exercises 01 and 02 are scored on the same seven answer-key steps: a Defender exclusion, a weakened execution policy, a tool download, and four ATT&CK techniques (encoded PowerShell, a scheduled task, a Run key, and a `rundll32` proxy launch). Exercise 02 also added a script that set and removed a second exclusion within a second. Exercise 03 used seven new steps aimed at the gaps: the execution policy at machine and process scope, a script run from `%TEMP%` with the policy bypassed, Run keys written two ways, a Defender exclusion, and a cleanup that put everything back. Two of its steps were left without a rule on purpose, to test whether the operator finds them from telemetry alone. Exercise 04 changed every alerting step to a variant the rules had not seen (user-scope policy, `Set-ItemProperty`, `reg.exe` on HKLM RunOnce, a process exclusion), reran the sub-second exclusion and the policy restore, and ran a temp script through `-Command`, a gap documented in the bypass rule.

| | Exercise 01 (8 Dec) | Exercise 02 (9 Dec) | Exercise 03 (15 Dec) | Exercise 04 (18 Dec) |
| --- | --- | --- | --- | --- |
| Steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 (4 of the 5 meant to alert) | 6 of 7 (**all 6** meant to alert; one of step 6's three rules was blinded) |
| Steps the AI operator found | 5 of 7 | 6 of 7 | **7 of 7** | **7 of 7** |
| Verdict agreement with the analyst | Differed (the operator correctly left authorization open) | Agreed | Agreed | Agreed |
| What changed before it | | Registry and event-log collection, script block logging, five new rules, new operator rules | Two execution-policy rules, a calibration session timing Defender's event 5007, alert grouping into cases, new operator rules | The policy rule now sees deletes, two Run-key rules, operator rules to check every state change for its alert, session timing recorded on the host |

Exercise 03's one missing alert was the cleanup. Restoring the execution policy to `Undefined` deletes the registry value, and the rule watched only writes. The rule now matches deletes too, and two new Run-key rules cover the PowerShell-written Run value that no rule saw. The operator tested all three against the exercise session and nine days of telemetry before I deployed them: find, fix, retest.

Exercise 04 confirmed both fixes: the policy restore alerted, the sub-second exclusion again produced no 5007 (133 ms, checked against the endpoint's own log), and both new Run-key rules fired on their first blind run. Its one missing alert was not a rule failure (finding 6). One caveat: a run-sheet row pasted into the session by mistake named a detection, so the operator could tell it was a test. No technical finding relied on that.

**How to read these numbers.** These are development runs: I designed each exercise to test what the previous one missed, so the trend shows the lab improving on its own technique set, not general detection ability. The "found" row is the interactive operator, which I ask to review the whole session; automated triage sees only steps that raised an alert, and its live time to triage is not measured yet. The full list of limitations is in the [lab overview](./README.md#what-the-numbers-do-and-dont-show). Exercise 05 will be the first frozen validation run.

## Six findings I'd talk about in an interview

**1. The "read-only" AI wasn't, and the test caught it.** In a planned boundary test, I authorized the operator to make one isolation call, expecting LimaCharlie to refuse it. Instead the host was isolated. Root cause: the operator's API key had been created under my owner account, so it carried owner permissions. The only control that had held was the model's own instructions, and instructions are not access control. I rebuilt the identity, kept the key in the OS keyring out of the AI's reach, and wrote [`lc-operator-check`](./scripts/lc-operator-check) to verify the permissions. The retest was refused with `401 missing permission sensor.task`. ([Write-up](./RUNBOOK.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**2. Overlapping detections caught a 318 ms evasion.** In exercise 02, a script added a Defender exclusion and removed it 318 ms later. Defender wrote no event 5007, so the event-log rule had nothing to match. The registry rule still fired. I had built three exclusion rules on three independent sources (event log, registry, PowerShell script blocks) because exercise 01's exclusion had gone completely unseen. ([Rules](./detections/))

**3. The AI's miss became a rule, not an excuse.** The operator missed the execution-policy change in both exercises. In exercise 02 the evidence was collected, but it only searched for what the alerts implied. Its rules now require listing every script block and every registry write of a session in scope, and the miss is documented in its own report. ([Report, "Operator miss"](./investigations/2026-12-09-exercise-02-investigation.md#operator-miss-execution-policy-change))

**4. CI caught a stale ATT&CK mapping.** When I moved the rules into this repository, the validator checked every technique against the current MITRE ATT&CK release and failed: T1562.001 (Impair Defenses: Disable or Modify Tools) has been revoked and replaced by T1685 in the new Defense Impairment tactic. The three exclusion rules now map to T1685, with the old ID kept for reference.

**5. The alert that didn't fire was on the cleanup, not the attack.** In exercise 03 every attack step alerted as planned, but the step that restored the execution policy did not: setting it back to `Undefined` deletes the value instead of writing it. The operator reported the restore but didn't ask whether a rule should have fired on it. Two fixes followed: the rule now matches deletes, and the operator's rules now say to check every state change, reverts included, for its expected alert. ([Rule](./detections/rules/lab-win-powershell-execution-policy-changed.yaml))

**6. A missing alert that was nobody's rule.** In exercise 04 a process exclusion stayed in place for 3.5 minutes and the event 5007 rule stayed silent. The operator noticed that LimaCharlie had received no Defender events at all since a Defender platform update 3 minutes earlier, while other logs kept flowing. It called the cause unknown and asked for the endpoint's own log. That log showed Defender had written every event, so the sensor had stopped delivering that one channel. Comparing record numbers pinned the stall to the second of the update. A reboot released the held events, hours late. Fixes: a baseline with Defender already updated, a health-check rule that marks the moment, and an operator rule to compare record numbers when a log goes quiet. ([Report](./investigations/2026-12-18-exercise-04-investigation.md), [rule](./detections/rules/lab-win-defender-platform-changed.yaml))

## How the AI operator is held to an evidence standard

- Every claim is labelled **observed**, **inferred** or **unknown**. Inconclusive is an allowed verdict.
- Every query goes in a log with its time range and result count, including empty ones. A claim that something did *not* happen must point to the empty query that shows it, and to proof that the data source is collected.
- Processes are linked by the sensor's atom IDs, not PIDs. Windows reused the exercise session's PID twice within 15 minutes.
- Every containment or remediation recommendation says how to undo it and how to confirm it worked.
- Autonomy is scored by incident-response phase (0 = analyst did it, 2 = operator acted alone). Containment and recovery are capped at "operator advises, analyst acts".

## Work samples

| Sample | What it shows |
| --- | --- |
| [Exercise 04 investigation](./investigations/2026-12-18-exercise-04-investigation.md) | The AI operator's report on a blind run: all seven steps found, two missing alerts explained (one a documented gap, one a sensor collection stall traced by record numbers), written blind and updated twice as evidence arrived |
| [Exercise 02 investigation](./investigations/2026-12-09-exercise-02-investigation.md) | The AI operator's full report: timeline, process tree, ATT&CK mapping, 88-entry query log, its own miss, and scoring |
| [Detection rules](./detections/) | Ten LimaCharlie rules with ATT&CK mapping, false positives, known gaps and unit tests; Sigma versions converted to Splunk SPL and Elastic ES\|QL |
| [Build runbook](./RUNBOOK.md) | Architecture, network isolation, fifteen problems diagnosed and fixed, operations |
| [Automated triage](./triage/) | Scheduled, headless, read-only first-pass triage: runner, prompt, permission profile, guardrails |
| [Scripts](./scripts/) | Baseline and restore, safe shutdown, keyring-backed MCP authentication, permission check |

## What's next

- **Exercise 05 as a frozen validation run:** no rule or operator changes from the start of preparation, techniques not used before, one benign lookalike to test over-escalation, and a planted prompt-injection string in the telemetry. Every miss is recorded before anything is fixed.
- **Live time-to-triage measurement** for the automated triage, reported separately from the interactive operator.
- **A degraded-evidence experiment:** remove a telemetry source on purpose and check that the operator answers "inconclusive" instead of guessing.
- **A Linux endpoint** and cross-platform rules.

*Tools: LimaCharlie EDR, Sysmon, Windows event logs, PowerShell, Claude Code with MCP, Sigma, pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, Btrfs, nftables/UFW, Bash, Python, GitHub Actions.*
