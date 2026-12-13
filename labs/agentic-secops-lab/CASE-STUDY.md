# Case study: a human-led SOC with a read-only AI operator

*Agentic SecOps Lab, December 2026. A five-minute read. The [build runbook](./README.md) has the full detail.*

## The question

AI agents are arriving in security operations. Can one investigate real endpoint telemetry well enough to help an analyst, without being trusted to change anything, and how would you measure whether it does?

## What I built

A small virtual SOC on a Linux laptop, built and run by me:

- **A monitored Windows 11 endpoint** on KVM/libvirt, on a segmented network that reaches the internet only through a VPN kill switch, with scripted baselines so every exercise starts from a known state.
- **LimaCharlie EDR** collecting process, network, DNS and registry events, plus the Defender and PowerShell event logs with script block logging.
- **Five custom detection rules**, mapped to MITRE ATT&CK and kept as [detection-as-code](./detections/) with unit tests and Sigma versions for Splunk and Elastic, checked by CI on every change.
- **An AI operator** (Claude Code with LimaCharlie's MCP server) that investigates and recommends but cannot act. Three independent guardrail layers enforce that, and a live test proves it.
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

Both exercises are scored on the same seven answer-key steps: a Defender exclusion, a weakened execution policy, a tool download, and four ATT&CK techniques (encoded PowerShell, a scheduled task, a Run key, and a `rundll32` proxy launch). Exercise 02 also added a script that set and removed a second exclusion within a second.

| | Exercise 01 (8 Dec) | Exercise 02 (9 Dec) |
| --- | --- | --- |
| Steps that raised an alert | 2 of 7 | **5 of 7** |
| Steps the AI operator found | 5 of 7 | **6 of 7** |
| Verdict agreement with the analyst | Differed (the operator correctly left authorization open) | Agreed |
| What changed in between | | Registry and event-log collection, script block logging, five new rules, new operator rules |

The two steps still without an alert are a tool download and the execution-policy change. Rules for the execution-policy gap are drafted for exercise 03.

## Four findings I'd talk about in an interview

**1. The "read-only" AI wasn't, and the test caught it.** In a planned boundary test, I authorized the operator to make one isolation call, expecting LimaCharlie to refuse it. Instead the host was isolated. Root cause: the operator's API key had been created under my owner account, so it carried owner permissions. The only control that had held was the model's own instructions, and instructions are not access control. I rebuilt the identity, kept the key in the OS keyring out of the AI's reach, and wrote [`lc-operator-check`](./scripts/lc-operator-check) to verify the permissions. The retest was refused with `401 missing permission sensor.task`. ([Write-up](./README.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**2. Overlapping detections caught a 318 ms evasion.** In exercise 02, a script added a Defender exclusion and removed it 318 ms later. Defender wrote no event 5007, so the event-log rule had nothing to match. The registry rule still fired. I had built three exclusion rules on three independent sources (event log, registry, PowerShell script blocks) because exercise 01's exclusion had gone completely unseen. ([Rules](./detections/))

**3. The AI's miss became a rule, not an excuse.** The operator missed the execution-policy change in both exercises. In exercise 02 the evidence was collected, but it only searched for what the alerts implied. Its rules now require listing every script block and every registry write of a session in scope, and the miss is documented in its own report. ([Report, "Operator miss"](./investigations/2026-12-09-exercise-02-investigation.md#operator-miss-execution-policy-change))

**4. CI caught a stale ATT&CK mapping.** When I moved the rules into this repository, the validator checked every technique against the current MITRE ATT&CK release and failed: T1562.001 (Impair Defenses: Disable or Modify Tools) has been revoked and replaced by T1685 in the new Defense Impairment tactic. The three exclusion rules now map to T1685, with the old ID kept for reference.

## How the AI operator is held to an evidence standard

- Every claim is labelled **observed**, **inferred** or **unknown**. Inconclusive is an allowed verdict.
- Every query goes in a log with its time range and result count, including empty ones. A claim that something did *not* happen must point to the empty query that shows it, and to proof that the data source is collected.
- Processes are linked by the sensor's atom IDs, not PIDs. Windows reused the exercise session's PID twice within 15 minutes.
- Every containment or remediation recommendation says how to undo it and how to confirm it worked.
- Autonomy is scored by incident-response phase (0 = analyst did it, 2 = operator acted alone). Containment and recovery are capped at "operator advises, analyst acts".

## Work samples

| Sample | What it shows |
| --- | --- |
| [Exercise 02 investigation](./investigations/2026-12-09-exercise-02-investigation.md) | The AI operator's full report: timeline, process tree, ATT&CK mapping, 88-entry query log, its own miss, and scoring |
| [Detection rules](./detections/) | Five LimaCharlie rules with ATT&CK mapping, false positives, known gaps and unit tests; Sigma versions converted to Splunk SPL and Elastic ES\|QL |
| [Build runbook](./README.md) | Architecture, network isolation, fifteen problems diagnosed and fixed, operations |
| [Scripts](./scripts/) | Baseline and restore, safe shutdown, keyring-backed MCP authentication, permission check |

## What's next

- **Exercise 03.** Rules for the execution-policy gaps, a timing test for when Defender writes event 5007, and a fix for a `reg.exe` registry collection gap.
- **Automated first-pass triage.** When a detection fires, the operator drafts a triage report on its own (still read-only), and I measure time to triage.
- **A Linux endpoint** and cross-platform rules.

*Tools: LimaCharlie EDR, Sysmon, Windows event logs, PowerShell, Claude Code with MCP, Sigma, pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, Btrfs, nftables/UFW, Bash, Python, GitHub Actions.*
