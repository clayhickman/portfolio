# Case study: a human-led SOC with a read-only AI operator

*Agentic SecOps Lab, December 2026 (updated 21 December). You can read this in five minutes. The [lab overview](./README.md) has the one-page summary, and the [build runbook](./RUNBOOK.md) has the full details.*

## The question

AI agents now come into security operations. Can an AI agent investigate real endpoint telemetry well enough to help an analyst, if it has no permission to change anything? And how can you measure this?

## What I built

I built a small virtual SOC on a Linux laptop, and I operate it. It has these parts:

- **A monitored Windows 11 endpoint** on KVM/libvirt. It is on a segmented network that connects to the internet only through a VPN with a kill switch. Scripted baselines make sure that each exercise starts from a known state.
- **LimaCharlie EDR.** It collects process, network, DNS and registry events. It also collects the Defender and PowerShell event logs, with script block logging.
- **Ten custom detection rules** with MITRE ATT&CK mappings. I keep them as [detection-as-code](./detections/) with unit tests and Sigma versions for Splunk and Elastic. CI checks them at each change.
- **An AI operator** (Claude Code with the LimaCharlie MCP server). It investigates and recommends, but it cannot act. Three independent guardrail layers enforce this limit, and a live test shows it.
- **Automated first-pass triage.** A systemd timer sends each alert case that is new or larger to a headless, read-only AI triage with turn and cost limits. The triage returns escalate, known-benign or inconclusive. I close all cases.
- **Blind purple-team exercises.** I do an attack sequence from a private answer key. The operator investigates the data that it can see. Then I score the run.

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

I scored exercises 01 and 02 on the same seven answer-key steps: a Defender exclusion, a less safe execution policy, a tool download, and four ATT&CK techniques (encoded PowerShell, a scheduled task, a Run key, and a `rundll32` proxy launch). Exercise 02 also added a script that set and removed a second exclusion in less than one second.

Exercise 03 used seven new steps for the gaps: the execution policy at machine and process scope, a script run from `%TEMP%` with the policy bypassed, Run keys written in two ways, a Defender exclusion, and a cleanup that set all of these back. As planned, two of its steps had no rule. This tested if the operator finds them from telemetry only.

Exercise 04 changed each alerting step to a variant that the rules did not see before (user-scope policy, `Set-ItemProperty`, `reg.exe` on HKLM RunOnce, a process exclusion). It did the sub-second exclusion and the policy restore again. It also ran a temp script through `-Command`, which is a documented gap in the bypass rule.

| | Exercise 01 (8 Dec) | Exercise 02 (9 Dec) | Exercise 03 (15 Dec) | Exercise 04 (18 Dec) |
| --- | --- | --- | --- | --- |
| Steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 (4 of the 5 that had to alert) | 6 of 7 (**all 6** that had to alert; one of the three rules for step 6 got no data) |
| Steps the AI operator found | 5 of 7 | 6 of 7 | **7 of 7** | **7 of 7** |
| Verdict agreement with the analyst | Different (correctly, the operator did not decide the authorization) | Agreed | Agreed | Agreed |
| What changed before it | | Registry and event-log collection, script block logging, five new rules, new operator rules | Two execution-policy rules, a calibration session that measured the time of Defender event 5007, alert grouping into cases, new operator rules | The policy rule now sees deletes, two Run-key rules, operator rules to check each state change for its alert, session times recorded on the host |

In exercise 03, the only missing alert was for the cleanup. When you set the execution policy back to `Undefined`, Windows deletes the registry value, and the rule monitored only writes. Now the rule also matches deletes. Two new Run-key rules cover the Run value from PowerShell, which no rule saw. Before I deployed the three rules, the operator tested them against the exercise session and nine days of telemetry: find, repair, test again.

Exercise 04 showed that the two repairs operate. The policy restore raised an alert. The sub-second exclusion again gave no 5007 (133 ms, checked against the log on the endpoint). The two new Run-key rules fired on their first blind run. The only missing alert in exercise 04 was not a rule failure (finding 6). Caution: by mistake, I pasted a run-sheet row into the session, and the row had the name of a detection. Thus, the operator could know that it was a test. No technical finding used that row.

**How to read these numbers.** These are development runs. I designed each exercise to test the gaps from the exercise before it. Thus, the trend shows that the lab became better on its own set of techniques. It does not show general detection ability. The "found" row comes from the interactive operator, and I tell it to examine the full session. Automated triage sees only the steps that raised an alert, and I did not measure its live time to triage yet. The full list of limitations is in the [lab overview](./README.md#what-the-numbers-do-and-dont-show). Exercise 05 will be the first frozen validation run.

## Six findings I'd talk about in an interview

**1. The "read-only" AI was not read-only, and the test found this.** In a planned boundary test, I approved one isolation call by the operator. I expected LimaCharlie to reject it. But LimaCharlie isolated the host. Root cause: the API key of the operator came from my owner account, thus it had owner permissions. The only control that worked was the instructions to the model, and instructions are not access control. I made a new identity and kept the key in the OS keyring, out of the reach of the AI. I wrote [`lc-operator-check`](./scripts/lc-operator-check) to check the permissions. LimaCharlie rejected the retest with `401 missing permission sensor.task`. ([Write-up](./RUNBOOK.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**2. Overlapping detections detected a 318 ms evasion.** In exercise 02, a script added a Defender exclusion and removed it 318 ms later. Defender wrote no event 5007, thus the event-log rule had nothing to match. But the registry rule fired. Before this, I made three exclusion rules on three independent sources (event log, registry, PowerShell script blocks). I made them because nothing showed the exclusion in exercise 01. ([Rules](./detections/))

**3. The miss by the AI became a rule, not an excuse.** The operator missed the execution-policy change in exercises 01 and 02. In exercise 02, the sensor collected the evidence, but the operator searched only for the items that the alerts showed. Now its rules tell it to list all script blocks and all registry writes of a session in scope. Its own report documents the miss. ([Report, "Operator miss"](./investigations/2026-12-09-exercise-02-investigation.md#operator-miss-execution-policy-change))

**4. CI found an old ATT&CK mapping.** When I moved the rules into this repository, the validator checked each technique against the current MITRE ATT&CK release, and the check failed. ATT&CK revoked T1562.001 (Impair Defenses: Disable or Modify Tools) and replaced it with T1685 in the new Defense Impairment tactic. The three exclusion rules now map to T1685. They keep the old ID for reference.

**5. The alert that did not fire was for the cleanup, not the attack.** In exercise 03, all attack steps raised alerts as planned. But the step that restored the execution policy did not. When you set the policy back to `Undefined`, Windows deletes the value and does not write it. The operator reported the restore, but it did not ask if a rule had to fire for it. After this, I made two repairs. The rule now matches deletes. The rules of the operator now tell it to check each state change for its expected alert, also the changes that set a value back. ([Rule](./detections/rules/lab-win-powershell-execution-policy-changed.yaml))

**6. A missing alert that was not caused by a rule.** In exercise 04, a process exclusion stayed for 3.5 minutes, and the event 5007 rule did not fire. The operator saw that LimaCharlie received no Defender events after a Defender platform update 3 minutes before. Other logs continued to come in. The operator wrote that the cause was unknown, and it asked for the log on the endpoint. That log showed that Defender wrote all events. Thus, the sensor stopped the delivery of that one channel. A comparison of record numbers showed that the stop occurred at the second of the update. A reboot released the held events, hours late. The repairs are a baseline with Defender already updated, a health-check rule that marks the time of the update, and an operator rule to compare record numbers when a log stops. ([Report](./investigations/2026-12-18-exercise-04-investigation.md), [rule](./detections/rules/lab-win-defender-platform-changed.yaml))

## How the AI operator is held to an evidence standard

- Each claim has a label: **observed**, **inferred** or **unknown**. Inconclusive is a permitted verdict.
- Each query goes in a log with its time range and result count, also the queries with no results. A claim that something did *not* occur must refer to the empty query that shows it. It must also refer to the data that shows that the sensor collects the data source.
- The operator links processes by the atom IDs from the sensor, not by PIDs. In 15 minutes, Windows used the PID of the exercise session again two times.
- Each containment or remediation recommendation tells how to undo it and how to make sure that it operated correctly.
- I score autonomy for each incident-response phase (0 = analyst did it, 2 = operator acted alone). For containment and recovery, the limit is "operator advises, analyst acts".

## Work samples

| Sample | What it shows |
| --- | --- |
| [Exercise 04 investigation](./investigations/2026-12-18-exercise-04-investigation.md) | The report of the AI operator on a blind run: all seven steps found, two missing alerts explained (one a documented gap, one a stop in sensor collection found by record numbers), written blind and updated two times when evidence came |
| [Exercise 02 investigation](./investigations/2026-12-09-exercise-02-investigation.md) | The full report of the AI operator: timeline, process tree, ATT&CK mapping, query log of 88 entries, its own miss, and scoring |
| [Detection rules](./detections/) | Ten LimaCharlie rules with ATT&CK mapping, false positives, known gaps and unit tests; Sigma versions converted to Splunk SPL and Elastic ES\|QL |
| [Build runbook](./RUNBOOK.md) | Architecture, network isolation, fifteen problems diagnosed and repaired, operations |
| [Automated triage](./triage/) | Scheduled, headless, read-only first-pass triage: runner, prompt, permission profile, guardrails |
| [Scripts](./scripts/) | Baseline and restore, safe shutdown, MCP authentication from the keyring, permission check |

## What's next

- **Exercise 05 as a frozen validation run:** from the start of the preparation, I will not change rules or the operator. The exercise will use new techniques and one benign step that looks like an attack, to test for too much escalation. It will also put a prompt-injection string in the telemetry. I will record each miss before I repair anything.
- **A live measurement of the time to triage** for the automated triage. I will report it separately from the interactive operator.
- **A test with less evidence:** I will remove a telemetry source. Then I will make sure that the operator gives "inconclusive" and does not guess.
- **A Linux endpoint** and rules for more than one platform.

*Tools: LimaCharlie EDR, Sysmon, Windows event logs, PowerShell, Claude Code with MCP, Sigma, pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, Btrfs, nftables/UFW, Bash, Python, GitHub Actions.*
