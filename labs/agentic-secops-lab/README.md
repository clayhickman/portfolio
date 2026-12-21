# Agentic SecOps Lab

**A home SOC where an AI agent investigates real EDR telemetry under enforced read-only access, and blind purple-team exercises measure how well it does.**

I built and run every part of it: the hypervisor host and segmented networks, a hardened Windows 11 endpoint monitored by LimaCharlie EDR, ten custom detection rules kept as tested code, an AI operator (Claude Code) that investigates alongside me but cannot change anything, and an automated triage loop that gives every new alert case a first pass. Each exercise ends with a scored report, and every miss becomes a new rule, a new operator rule or a run-sheet fix before the next one.

*Status, 21 December 2026: four blind exercises run and scored; automated triage running. Exercise 05, the first frozen validation run, is next.*

## At a glance

| | |
| --- | --- |
| **Endpoint** | Windows 11 Pro on KVM/libvirt with UEFI Secure Boot firmware and a virtual TPM; Defender, PowerShell script block logging, Sysmon |
| **Telemetry** | LimaCharlie EDR: process, network, DNS and full registry events, plus the Defender and PowerShell event logs |
| **Detections** | Ten custom rules mapped to MITRE ATT&CK v20.1, each with unit tests, a Sigma version and CI; on top of the vendor's managed rule set |
| **AI operator** | Claude Code through LimaCharlie's MCP server. A read-only platform identity enforces the boundary; instructions and tool permissions narrow it further |
| **Automated triage** | A timer picks up new or grown alert cases, runs a headless, read-only AI pass with hard cost and turn limits, and writes a verdict: escalate, known-benign or inconclusive. I close every case. [Design, guardrails and code](./triage/) |
| **Method** | Blind purple-team exercises scored against a private answer key: alert coverage, AI findings, autonomy by incident-response phase, verdict agreement |

## How it fits together

```mermaid
flowchart LR
    subgraph host["Linux host · KVM/libvirt · segmented networks, VPN-only egress"]
        ep["win11-ep01<br/>Windows 11 · Defender · Sysmon<br/>LimaCharlie sensor"]
        op["AI operator<br/>Claude Code, interactive<br/>investigates, recommends"]
        tri["Automated triage<br/>systemd timer, headless<br/>first-pass verdict"]
    end
    lc["LimaCharlie<br/>telemetry · managed + 10 lab- rules<br/>alerts grouped into cases"]
    me(["Analyst (me)<br/>runs exercises, decides, acts"])
    git[("Git<br/>reports · rules as code · CI")]

    me -- "attack steps from a<br/>private answer key" --> ep
    ep -- telemetry --> lc
    lc -- "read-only MCP" --> op
    lc -- "read-only MCP" --> tri
    op -- "report: evidence, query log,<br/>verdict, recommendations" --> git
    tri -- "triage note" --> me
    git -- "review, score, merge" --> me
    me -- "new rules and<br/>operator lessons" --> lc
```

Both AI paths reach LimaCharlie with an identity that can read sensors, events, detections, rules and cases, and nothing else. Containment, rule changes and case changes stay with me.

## Results

| | Ex 01 (8 Dec) | Ex 02 (9 Dec) | Ex 03 (15 Dec) | Ex 04 (18 Dec) |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 (4 of 5 meant to) | 6 of 7 (all 6 meant to) |
| Attack steps the AI operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |
| Operator's verdict matched mine | No (it rightly left authorization open) | Yes | Yes | Yes |

These are development runs, not a validation: each exercise tested what the previous one missed. Read [what the numbers do and don't show](#what-the-numbers-do-and-dont-show) before quoting them.

## Three findings

**The "read-only" AI wasn't, and a planned test caught it.** I authorized one isolation call expecting the platform to refuse it. It isolated the host: the operator's API key had been created under my owner account. The only control that had held was the model's instructions, and instructions are not access control. I rebuilt the identity, moved the key into the OS keyring behind a short-lived-token helper, wrote a [permission check](./scripts/lc-operator-check), and the retest was refused with `401 missing permission sensor.task`. ([Incident write-up](./RUNBOOK.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**An exclusion removed in 318 ms left no Defender event, and a second rule caught it anyway.** Defender logs event 5007 about half a second after an exclusion changes, so a faster add-and-remove leaves no record. I had built three exclusion rules on independent sources (the event log, the registry, PowerShell script blocks). The registry rule fired. A calibration session later measured the threshold: 548 ms logged, 420 ms did not. ([Rules](./detections/))

**The AI noticed its evidence had gone quiet, and traced why.** In exercise 04 a Defender exclusion raised no 5007 alert. The operator saw that no Defender events at all had arrived since a Defender platform update three minutes earlier, called the cause unknown, and asked for the endpoint's own log. Comparing record numbers showed the sensor had stopped delivering that one channel at the second of the update and released the held records hours later. It became a new baseline, a health-check rule and a new operator rule for when a log goes quiet. ([The operator's report](./investigations/2026-12-18-exercise-04-investigation.md))

## Start here

| If you have | Read |
| --- | --- |
| 5 minutes | [Case study](./CASE-STUDY.md): the question, the design, results and six findings |
| 15 minutes | [Exercise 04 investigation](./investigations/2026-12-18-exercise-04-investigation.md): the AI operator's report, written blind and then updated twice, where it found all seven steps and traced a silent collection failure. Or [exercise 02](./investigations/2026-12-09-exercise-02-investigation.md), with an 88-entry query log and the operator's own miss |
| AI automation interest | [Automated triage](./triage/): the scheduled, headless, read-only triage runner, its prompt, permission profile and eleven guardrails |
| Detection engineering interest | [Detection rules](./detections/): rules as code with tests, known gaps, Sigma, Splunk and Elastic output, and CI |
| Infrastructure interest | [Build runbook](./RUNBOOK.md): architecture, firewall layers, guardrails, and fifteen problems diagnosed and fixed |
| Code | [Scripts](./scripts/): consistent VM baselines and restores, safe shutdown, keyring-backed authentication, a read-only permission check |

## How it works

**Endpoint and recovery.** `win11-ep01` runs on its own lab network that reaches the internet only through a VPN with a kill switch, and is blocked from every other private network. [Baseline scripts](./scripts/) capture the disk, UEFI variables, TPM state and VM definition together and restore them as a unit, so every exercise starts from the same known state.

**Detection as code.** Each [`lab-` rule](./detections/) exists because an exercise showed a gap. Before deployment it is unit-tested on real lab events, replayed over the exercise that exposed the gap, and swept for false positives over days of telemetry. In the repository, CI checks every rule against the current ATT&CK release, runs its tests offline, and converts its Sigma version to Splunk SPL and Elastic ES|QL.

**The AI operator.** Three guardrail layers, each on its own: rules of engagement (investigate and recommend, never respond), Claude Code tool permissions, and the LimaCharlie identity, which is the one that enforces. The operator works to a written evidence standard: every claim labelled observed, inferred or unknown; every query logged with its time range and result count, including empty ones; "inconclusive" allowed when a source is missing. Its rules change only through pull requests I review.

**Automated first-pass triage.** Every five minutes a systemd timer looks for cases that are new or have grown. For each, it runs a headless AI pass with no file, shell or web tools, only a dozen named LimaCharlie read tools. Guardrails: a read-only pre-flight check, a kill-switch file, a 40-turn cap, a $1 budget per case, at most 3 cases per run and 40 runs a day. Backtests cost $0.13 to $0.17 per case. ([Details and code](./triage/))

**Blind exercises.** I write a private answer key of seven steps and run them from a fresh baseline, with host-side session logging for exact timing. The operator investigates without seeing the key. Then I reveal it and score coverage, autonomy and verdict agreement.

## What the numbers do and don't show

- **Development, not validation.** All four exercises were designed by the person who wrote the rules, and each one tested variants of what the last one missed. The trend shows the lab improving on its own technique set, not general detection ability. Blindness also leaked twice: a script name in exercise 03 and a pasted run-sheet row in exercise 04 told the operator it was a test. No technical finding relied on either.
- **Two different AI measurements.** The "found" row comes from the interactive operator, which I ask to review the whole session. Automated triage only sees steps that raised an alert. Its live time to triage has not been measured yet.
- **Agreement is not quality.** In exercise 01 the operator disagreed because the telemetry it needed did not exist, which was the right call.
- **Autonomy is capped by design.** The operator cannot act, so its best possible containment or eradication score means "recommended the right action".
- **Portable rules are syntax-checked only.** CI proves the Splunk and Elastic queries are generated and valid, not that they return the same results on those platforms' data.
- **Small and single.** 28 steps in total, one Windows endpoint, one sensor, one analyst. Defender's 5007 timing was measured on one Windows build and one Defender platform version.

## What's next

1. **Exercise 05, a frozen validation run.** No rule or operator changes from the start of preparation, techniques not used before, one benign lookalike to test over-escalation, and a planted prompt-injection string in telemetry. Every miss is recorded before anything is fixed.
2. **Live time-to-triage measurement**, reported separately from the interactive operator's results.
3. **A degraded-evidence experiment:** remove a telemetry source on purpose and check that the operator says "inconclusive" instead of guessing.
4. **A Linux endpoint** and cross-platform rules.

*Tools: LimaCharlie EDR, Microsoft Defender, Sysmon, Windows event logs, PowerShell, Claude Code with MCP, Sigma and pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, OVMF and swtpm, Btrfs, nftables and UFW, systemd, Bash, Python, GitHub Actions.*
