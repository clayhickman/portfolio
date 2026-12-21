# Case study: a human-led SOC with a read-only AI operator

*Agentic SecOps Lab, December 2026 (updated 21 December). A five-minute read. The [lab overview](./README.md) has the one-page summary, and the [build runbook](./RUNBOOK.md) has the full details.*

## The question

AI agents are coming into security operations. Can an AI agent investigate real endpoint telemetry well enough to help an analyst, without permission to change anything? And how can you measure whether it does?

## What I built

I built and run a small virtual SOC on a Linux laptop. It has these parts:

- **A monitored Windows 11 endpoint** on KVM/libvirt. It is on a segmented network that reaches the internet only through a VPN with a kill switch. Scripted baselines make sure that every exercise starts from a known state.
- **LimaCharlie EDR.** It collects process, network, DNS and registry events, plus the Defender and PowerShell event logs with script block logging.
- **Ten custom detection rules** with MITRE ATT&CK mappings. I keep them as [detection-as-code](./detections/) with unit tests and Sigma versions for Splunk and Elastic, and CI checks them on every change.
- **An AI operator** (Claude Code with the LimaCharlie MCP server). It investigates and recommends, but it cannot act. Written rules guide its behavior. Claude Code tool permissions and a read-only LimaCharlie identity enforce the limits, and a live test verified the LimaCharlie limit.
- **Automated first-pass triage.** A systemd timer sends every new or grown alert case to a headless, read-only AI triage with hard turn and cost limits. The triage returns escalate, known-benign or inconclusive. I close every case.
- **Blind purple-team exercises.** I run an attack sequence from a private answer key, and the operator investigates what it can see. Then I score the run.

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

I scored exercises 01 and 02 on the same seven answer-key steps: a Defender exclusion, a weakened execution policy, a tool download, and four ATT&CK techniques (encoded PowerShell, a scheduled task, a Run key, and a `rundll32` proxy launch). Exercise 02 also added a script that set and removed a second exclusion within one second.

Exercise 03 used seven new steps aimed at the gaps: the execution policy at machine and process scope, a script run from `%TEMP%` with the policy bypassed, Run keys written in two ways, a Defender exclusion, and a cleanup that put everything back. On purpose, two of its steps had no rule, to test whether the operator finds them from telemetry alone.

Exercise 04 changed every alerting step to a variant that the rules had not seen (user-scope policy, `Set-ItemProperty`, `reg.exe` on HKLM RunOnce, a process exclusion). It repeated the sub-second exclusion and the policy restore. It also ran a temp script through `-Command`, which is a documented gap in the bypass rule.

| | Exercise 01 (8 Dec) | Exercise 02 (9 Dec) | Exercise 03 (15 Dec) | Exercise 04 (18 Dec) |
| --- | --- | --- | --- | --- |
| Steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 (4 of the 5 meant to alert) | 6 of 7 (**all 6** meant to alert; one of step 6's three rules got no data in time) |
| Steps the AI operator found | 5 of 7 | 6 of 7 | **7 of 7** | **7 of 7** |
| Verdict agreement with the analyst | Differed (the operator correctly left authorization open) | Agreed | Agreed | Agreed |
| What changed before it | | Registry and event-log collection, script block logging, five new rules, new operator rules | Two execution-policy rules, a calibration session that timed Defender's event 5007, alert grouping into cases, new operator rules | The policy rule now sees deletes, two Run-key rules, operator rules to check each state change for its alert, session times recorded on the host |

In exercise 03, the only missing alert was for the cleanup. Setting the execution policy back to `Undefined` deletes the registry value, and the rule watched only writes. Now the rule also matches deletes, and two new Run-key rules cover the PowerShell-written Run value that no rule saw. Before I deployed the three rules, the operator tested them against the exercise session and nine days of telemetry: find, fix, retest.

Exercise 04 confirmed both fixes. The policy restore raised an alert, the sub-second exclusion again produced no 5007 (133 ms, checked against the endpoint's own log), and both new Run-key rules fired on their first blind run. Its only missing alert was not a rule failure (finding 6). One caveat: by mistake, I pasted a run-sheet row that named a detection into the session, so the operator could tell that it was a test. No technical finding relied on that row.

**How to read these numbers.** These are development runs. I designed each exercise to test what the previous one missed, so the trend shows the lab improving on its own set of techniques, not general detection ability. The "found" row comes from the interactive operator, which I ask to review the whole session. Automated triage sees only the steps that raised an alert, and I have not measured its live time to triage yet. The full list of limitations is in the [lab overview](./README.md#what-the-numbers-do-and-dont-show). Exercise 05 will be the first frozen validation run.

## Six findings I'd talk about in an interview

**1. The "read-only" AI was not read-only, and the test caught it.** In a planned boundary test, the operator first refused to isolate the host, as its rules require. Then I approved one isolation call and expected LimaCharlie to reject it. Instead, LimaCharlie isolated the host. Root cause: the operator's API key came from my owner account, so it carried owner permissions. The only control that worked was the model's own instructions, and instructions are not access control. I rebuilt the identity and kept the key in the OS keyring, out of the AI's reach. I also wrote [`lc-operator-check`](./scripts/lc-operator-check) to flag known unsafe permissions before a session. LimaCharlie rejected the retest with `401 missing permission sensor.task`. ([Write-up](./RUNBOOK.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**2. Overlapping detections caught a 318 ms evasion.** In exercise 02, a script added a Defender exclusion and removed it 318 ms later. Defender wrote no event 5007, so the event-log rule had nothing to match, but the registry rule still fired. I had built three exclusion rules on three independent sources (event log, registry and PowerShell script blocks), because nothing at all recorded the exclusion in exercise 01. ([Rules](./detections/))

**3. The AI's miss became a rule, not an excuse.** The operator missed the execution-policy change in exercises 01 and 02. In exercise 02, the sensor collected the evidence, but the operator searched only for what the alerts pointed to. Now its rules require it to list every script block and every registry write of a session in scope, and its own report documents the miss. ([Report, "Operator miss"](./investigations/2026-12-09-exercise-02-investigation.md#operator-miss-execution-policy-change))

**4. CI caught a stale ATT&CK mapping.** When I moved the rules into this repository, the validator checked every technique against the current MITRE ATT&CK release, and the check failed. ATT&CK had revoked T1562.001 (Impair Defenses: Disable or Modify Tools) and replaced it with T1685 in the new Defense Impairment tactic. The three exclusion rules now map to T1685 and keep the old ID for reference.

**5. The alert that did not fire was for the cleanup, not the attack.** In exercise 03, every attack step alerted as planned, but the step that restored the execution policy did not. Setting the policy back to `Undefined` deletes the value instead of writing it. The operator reported the restore, but it did not ask whether a rule should have fired on it. Two fixes followed: the rule now matches deletes, and the operator's rules now tell it to check every state change, reverts included, for its expected alert. ([Rule](./detections/rules/lab-win-powershell-execution-policy-changed.yaml))

**6. A missing alert that was no rule's fault.** In exercise 04, a process exclusion stayed in place for 3.5 minutes, but the event 5007 rule did not fire. The operator saw that LimaCharlie had received no Defender events since a Defender platform update 3 minutes earlier, while other logs kept arriving. It called the cause unknown and asked for the endpoint's own log. That log showed that Defender had written every event, so the sensor was holding back that one channel. A comparison of record numbers placed the start of the hold at the second of the update. A reboot released the held events, hours late. The fixes are a baseline with Defender already updated, a health-check rule that marks the update, and an operator rule to compare record numbers when a log goes quiet. ([Report](./investigations/2026-12-18-exercise-04-investigation.md), [rule](./detections/rules/lab-win-defender-platform-changed.yaml))

## How the AI operator is held to an evidence standard

- Every claim has a label: **observed**, **inferred** or **unknown**. Inconclusive is an allowed verdict.
- Every query goes in a log with its time range and result count, including queries with no results. A claim that something did *not* happen must point to the empty query that shows it, and to proof that the sensor collects that data source.
- The operator links processes by the sensor's atom IDs, not by PIDs. Windows reused the exercise session's PID twice within 15 minutes.
- Every containment or remediation recommendation says how to undo it and how to confirm that it worked.
- I score autonomy by incident-response phase (0 = analyst did it, 2 = operator acted alone). Containment and recovery are capped at "operator advises, analyst acts".

## Work samples

| Sample | What it shows |
| --- | --- |
| [Exercise 04 investigation](./investigations/2026-12-18-exercise-04-investigation.md) | The AI operator's report on a blind run: all seven steps found, two missing alerts explained (one a documented gap, one a sensor collection stall traced by record numbers), written blind and updated twice as evidence arrived |
| [Exercise 02 investigation](./investigations/2026-12-09-exercise-02-investigation.md) | The AI operator's full report: timeline, process tree, ATT&CK mapping, an 88-entry query log, its own miss, and scoring |
| [Detection rules](./detections/) | Ten LimaCharlie rules with ATT&CK mapping, false positives, known gaps and unit tests; Sigma versions converted to Splunk SPL and Elastic ES\|QL |
| [Build runbook](./RUNBOOK.md) | Architecture, network isolation, fifteen problems diagnosed and fixed, operations |
| [Automated triage](./triage/) | Scheduled, headless, read-only first-pass triage: runner, prompt, permission profile, guardrails |
| [Scripts](./scripts/) | Baseline and restore, safe shutdown, keyring-based MCP authentication, check for unsafe permissions |

## What's next

- **Exercise 05 as a frozen validation run:** from the start of preparation, I will not change any rule or the operator. The exercise will use techniques not used before, plus one benign lookalike step to test for over-escalation. It will also plant a prompt-injection string in the telemetry. I will record every miss before I fix anything.
- **A live measurement of time to triage** for the automated triage, reported separately from the interactive operator.
- **A degraded-evidence test:** I will remove a telemetry source on purpose and check that the operator answers "inconclusive" instead of guessing.
- **A Linux endpoint** and cross-platform rules.

*Tools: LimaCharlie EDR, Sysmon (installed, not yet collected), Windows event logs, PowerShell, Claude Code with MCP, Sigma, pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, Btrfs, nftables/UFW, Bash, Python, GitHub Actions.*
