# Agentic SecOps Lab

**This lab is a home SOC. In it, an AI agent investigates real EDR telemetry, and the platform enforces read-only access for the agent. Blind purple-team exercises measure the quality of its work.**

I built all parts of the lab, and I operate them. The lab has these parts:

- The hypervisor host and the segmented networks.
- A hardened Windows 11 endpoint that LimaCharlie EDR monitors.
- Ten custom detection rules that I keep as tested code.
- An AI operator (Claude Code) that investigates with me, but cannot change anything.
- An automated triage loop that does a first triage of each new alert case.

Each exercise ends with a scored report. Before the next exercise, each miss becomes a new rule, a new operator rule or a correction to the run sheet.

*Status, 21 December 2026: I did and scored four blind exercises. Automated triage operates now. Exercise 05, the first frozen validation run, is next.*

## At a glance

| | |
| --- | --- |
| **Endpoint** | Windows 11 Pro on KVM/libvirt with UEFI Secure Boot firmware and a virtual TPM; Defender, PowerShell script block logging, Sysmon |
| **Telemetry** | LimaCharlie EDR: process, network, DNS and full registry events, plus the Defender and PowerShell event logs |
| **Detections** | Ten custom rules with MITRE ATT&CK v20.1 mappings. Each rule has unit tests, a Sigma version and CI. They add to the managed rule set from the vendor |
| **AI operator** | Claude Code through the LimaCharlie MCP server. A read-only platform identity enforces the boundary. Instructions and tool permissions make the boundary narrower |
| **Automated triage** | A timer finds alert cases that are new or larger. For each case, it starts a headless, read-only AI triage with cost and turn limits. The triage writes a verdict: escalate, known-benign or inconclusive. I close all cases. [Design, guardrails and code](./triage/) |
| **Method** | Blind purple-team exercises that I score against a private answer key: alert coverage, AI findings, autonomy by incident-response phase, verdict agreement |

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

The two AI paths connect to LimaCharlie with an identity that can read sensors, events, detections, rules and cases. It can do nothing more. Only I do containment, rule changes and case changes.

## Results

| | Ex 01 (8 Dec) | Ex 02 (9 Dec) | Ex 03 (15 Dec) | Ex 04 (18 Dec) |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 (4 of 5 meant to) | 6 of 7 (all 6 meant to) |
| Attack steps the AI operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |
| Operator's verdict matched mine | No (correctly, it did not decide the authorization) | Yes | Yes | Yes |

These are development runs, not a validation: each exercise tested the gaps from the exercise before it. Before you quote the numbers, read [what the numbers do and don't show](#what-the-numbers-do-and-dont-show).

## Three findings

**The "read-only" AI was not read-only, and a planned test found this.** I approved one isolation call, and I expected the platform to reject it. But the call isolated the host, because the API key of the operator came from my owner account. The only control that worked was the instructions to the model, and instructions are not access control. I made a new identity and put the key in the OS keyring, behind a helper for short-lived tokens. I wrote a [permission check](./scripts/lc-operator-check). The platform rejected the retest with `401 missing permission sensor.task`. ([Incident write-up](./RUNBOOK.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**An exclusion that was removed in 318 ms left no Defender event, but a second rule detected it.** Defender logs event 5007 approximately half a second after an exclusion changes. Thus, if you add and remove an exclusion more quickly, Defender records nothing. Before this, I made three exclusion rules that use independent sources (the event log, the registry, PowerShell script blocks). The registry rule fired. Later, a calibration session measured the limit: 548 ms logged, 420 ms did not. ([Rules](./detections/))

**The AI saw that its evidence had stopped, and it found the cause.** In exercise 04, a Defender exclusion raised no 5007 alert. The operator saw that no Defender events came after a Defender platform update, three minutes before. It wrote that the cause was unknown, and it asked for the log on the endpoint. A comparison of record numbers showed the cause. At the second of the update, the sensor stopped the delivery of that one channel. Hours later, it sent the records that it held. The result was a new baseline, a health-check rule and a new operator rule for a log that stops. ([The operator's report](./investigations/2026-12-18-exercise-04-investigation.md))

## Start here

| If you have | Read |
| --- | --- |
| 5 minutes | [Case study](./CASE-STUDY.md): the question, the design, results and six findings |
| 15 minutes | [Exercise 04 investigation](./investigations/2026-12-18-exercise-04-investigation.md): the report of the AI operator. It wrote the report blind and then updated it two times. It found all seven steps and the cause of a collection failure that gave no warning. Or [exercise 02](./investigations/2026-12-09-exercise-02-investigation.md), with a query log of 88 entries and a miss by the operator |
| AI automation interest | [Automated triage](./triage/): the scheduled, headless, read-only triage runner, with its prompt, its permission profile and its eleven guardrails |
| Detection engineering interest | [Detection rules](./detections/): rules as code with tests, known gaps, Sigma, Splunk and Elastic output, and CI |
| Infrastructure interest | [Build runbook](./RUNBOOK.md): architecture, firewall layers, guardrails, and fifteen problems that I diagnosed and repaired |
| Code | [Scripts](./scripts/): VM baselines and restores that stay consistent, safe shutdown, authentication from the keyring, a read-only permission check |

## How it works

**Endpoint and recovery.** `win11-ep01` operates on its own lab network. This network connects to the internet only through a VPN with a kill switch. It cannot connect to other private networks. [Baseline scripts](./scripts/) save the disk, the UEFI variables, the TPM state and the VM definition together. They restore these items as one unit. Thus, each exercise starts from the same known state.

**Detection as code.** I made each [`lab-` rule](./detections/) because an exercise showed a gap. Before I deploy a rule, I do three checks. I unit-test it on real lab events. I replay it over the exercise that showed the gap. I search days of telemetry for false positives. In the repository, CI checks each rule against the current ATT&CK release, runs its tests offline, and converts its Sigma version to Splunk SPL and Elastic ES|QL.

**The AI operator.** The operator has three guardrail layers, and each layer operates independently:

- Rules of engagement (investigate and recommend, never respond).
- Claude Code tool permissions.
- The LimaCharlie identity. This is the layer that enforces.

The operator obeys a written evidence standard. Each claim has a label: observed, inferred or unknown. The operator logs each query with its time range and result count, also the queries with no results. It can give the verdict "inconclusive" when a source is missing. Its rules change only through pull requests that I review.

**Automated first-pass triage.** At intervals of five minutes, a systemd timer looks for cases that are new or larger. For each case, it starts a headless AI triage. This triage has no file, shell or web tools, only twelve named LimaCharlie read tools. The guardrails are a read-only pre-flight check, a kill-switch file, a limit of 40 turns, a budget of $1 for each case, and a maximum of 3 cases for each run and 40 runs each day. In backtests, each case cost $0.13 to $0.17. ([Details and code](./triage/))

**Blind exercises.** I write a private answer key of seven steps. I do the steps from a new baseline, and the host logs the session for exact times. The operator investigates, but it does not see the key. Then I show the key and score coverage, autonomy and verdict agreement.

## What the numbers do and don't show

- **Development, not validation.** The person who wrote the rules also designed all four exercises. Each exercise tested variants of the gaps from the exercise before it. The trend shows that the lab became better on its own set of techniques. It does not show general detection ability. Also, the blind condition failed two times. In exercise 03 a script name, and in exercise 04 a pasted row from the run sheet, told the operator that it was a test. No technical finding used either of these.
- **Two different AI measurements.** The "found" row comes from the interactive operator. I tell it to examine the full session. Automated triage sees only the steps that raised an alert. I did not measure its live time to triage yet.
- **Agreement is not quality.** In exercise 01, the operator did not agree with me, because the telemetry that it needed did not exist. That was the correct decision.
- **The design sets a limit on autonomy.** The operator cannot act. Thus, its highest possible score for containment or eradication means "recommended the correct action".
- **For portable rules, CI checks only the syntax.** CI shows that the Splunk and Elastic queries are generated and valid. It does not show that they give the same results on the data of those platforms.
- **Small and single.** The exercises have a total of 28 steps, one Windows endpoint, one sensor and one analyst. I measured the Defender 5007 time on one Windows build and one Defender platform version.

## What's next

1. **Exercise 05, a frozen validation run.** From the start of the preparation, I will not change rules or the operator. The exercise will use new techniques and one benign step that looks like an attack, to test for too much escalation. It will also put a prompt-injection string in the telemetry. I will record each miss before I repair anything.
2. **A live measurement of the time to triage.** I will report it separately from the results of the interactive operator.
3. **A test with less evidence:** I will remove a telemetry source. Then I will make sure that the operator gives "inconclusive" and does not guess.
4. **A Linux endpoint** and rules for more than one platform.

*Tools: LimaCharlie EDR, Microsoft Defender, Sysmon, Windows event logs, PowerShell, Claude Code with MCP, Sigma and pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, OVMF and swtpm, Btrfs, nftables and UFW, systemd, Bash, Python, GitHub Actions.*
