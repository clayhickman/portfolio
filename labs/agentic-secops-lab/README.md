# Agentic SecOps Lab

**A home security operations center (SOC) where an AI agent investigates attacks that I run against my own Windows computer. The AI can read the evidence but cannot change anything. I don't tell it what I did, then I score what it found.**

Across four exercises, automatic alerts caught 17 of 28 attack steps, and the AI found 25.

I built and run every part of the lab:

- The Linux host that runs the virtual machines, and the separate networks they use.
- A Windows 11 virtual machine, the "endpoint". LimaCharlie, an endpoint detection and response (EDR) tool, records what happens on it and raises alerts.
- Ten custom detection rules, kept as code and tested automatically on every change.
- An AI operator (Claude Code) that investigates alongside me but cannot change anything.
- Automated triage: the same AI takes a first look at every new case (a group of related alerts).

Every exercise ends with a scored report. Before the next one, I fix what was missed: a new detection rule, a new instruction for the AI, or a better test plan.

*Status, 21 December 2026: four exercises run and scored, and automated triage running. Exercise 05 is next. For it, I will freeze the rules and the AI's instructions, then use attack techniques the lab has not seen.*

## At a glance

| | |
| --- | --- |
| **Endpoint** | Windows 11 Pro on KVM/libvirt with UEFI Secure Boot firmware and a virtual TPM; Defender, PowerShell script block logging, Sysmon |
| **Telemetry** | LimaCharlie EDR: process, network, DNS and full registry events, plus the Defender and PowerShell event logs |
| **Detections** | Ten custom rules with MITRE ATT&CK v20.1 mappings. Each rule has unit tests, a Sigma version and CI. They run alongside the vendor's managed rule set |
| **AI operator** | Claude Code, connected to LimaCharlie through its MCP server (the interface that gives an AI access to a tool). It has its own LimaCharlie account with read-only permissions, so LimaCharlie refuses any change. Its instructions and Claude Code's own tool permissions add two more limits |
| **Automated triage** | A timer checks for cases that are new or have gained alerts. For each one, it starts a read-only AI review that runs unattended, with hard limits on cost and length. The AI writes a verdict: escalate, known-benign or inconclusive. I close every case. [Design, guardrails and code](./triage/) |
| **Method** | Blind purple-team exercises: I run the attack and the defense, and the AI investigates without seeing the list of attack steps. I score what the alerts caught, what the AI found, how much it did without my help, and whether we reached the same conclusion |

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

The AI operator and the automated triage both use a LimaCharlie account that can read the evidence, alerts, rules and cases but cannot change them. Only I can disconnect a computer, change a rule or close a case.

## Results

| | Ex 01 (8 Dec) | Ex 02 (9 Dec) | Ex 03 (15 Dec) | Ex 04 (18 Dec) |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 (5 had a rule meant to catch them) | 6 of 7 (all 6 that had a rule meant to catch them) |
| Attack steps the AI found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |
| The AI's conclusion matched mine | No (it could not tell whether the activity was authorized, because the data it needed was not collected) | Yes | Yes | Yes |

I improved the lab after each exercise and designed the next one around what was missed, so these scores show progress, not proof. Before you quote the numbers, read [what the numbers do and don't show](#what-the-numbers-do-and-dont-show).

## Three findings

**My "read-only" AI was able to cut a computer off the network.** The AI had instructions never to change anything, and it refused when I asked it to isolate the endpoint (disconnect it from the network). To check that there was a second barrier, I then approved one isolation request myself and expected LimaCharlie to block it. It didn't, and the endpoint went offline. The cause was my mistake: I had created the AI's API key under my own owner account, so it had full permissions. Until then, only the AI's instructions had stood in the way.

I gave the AI its own LimaCharlie account with read-only permissions. I moved its key into the operating system's protected key storage, and I wrote a [script that checks its permissions](./scripts/lc-operator-check). When I repeated the test, LimaCharlie refused the request with `401 missing permission sensor.task`. The lesson: instructions tell an AI what it should do, but only permissions limit what it can do. ([Incident write-up](./RUNBOOK.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**One of my alerts missed an attack step that lasted a third of a second. Another caught it.** Attackers sometimes add an "exclusion" to Microsoft Defender, the antivirus built into Windows. It tells Defender to ignore a folder, so they can hide files there. In exercise 02, my script added an exclusion and removed it 318 milliseconds later. Defender takes about half a second to log a change like this (as event 5007), so it logged nothing, and the alert that reads Defender's log saw nothing.

I had written three rules for this technique, each using a different source of evidence: Defender's log, the Windows registry (where the setting is stored) and PowerShell's record of the commands that ran. The registry rule caught it. Later, I measured the timing: a change that lasted 548 ms was logged, and one that lasted 420 ms was not. The lesson: don't rely on one source of evidence for an important alert. ([Rules](./detections/))

**An alert didn't fire, and the AI spotted that evidence was missing.** In exercise 04, I added a Defender exclusion that should have raised an alert from Defender's log, and that alert never came. The AI noticed that no Defender logs at all had arrived since Defender updated itself three minutes earlier, while other logs kept arriving. It said that it did not know the cause, and it asked for the endpoint's own copy of the log.

That copy showed that Defender had recorded everything. Every log record has a number, and comparing the numbers showed that the records stopped arriving during the update. The LimaCharlie software on the endpoint was holding them back, with no warning, and delivered them about 3.5 hours later, after a reboot. I then made three fixes: a new starting image with Defender already updated, a rule that tells me when such an update happens, and an instruction for the AI to compare record numbers when a log goes silent. The lesson: no alert can mean no attack, or it can mean no data. ([The AI's report](./investigations/2026-12-18-exercise-04-investigation.md))

## Start here

| If you have | Read |
| --- | --- |
| 5 minutes | [Case study](./CASE-STUDY.md): the question, the design, results and six findings |
| 15 minutes | [Exercise 04 investigation](./investigations/2026-12-18-exercise-04-investigation.md): the AI operator's report, written blind and then updated twice. It found all seven steps and traced a silent collection failure. Or [exercise 02](./investigations/2026-12-09-exercise-02-investigation.md), with an 88-entry query log and the operator's own miss |
| AI automation interest | [Automated triage](./triage/): the scheduled, headless, read-only triage runner, its prompt, its permission profile and its eleven guardrails |
| Detection engineering interest | [Detection rules](./detections/): rules as code with tests, known gaps, Sigma, Splunk and Elastic output, and CI |
| Infrastructure interest | [Build runbook](./RUNBOOK.md): architecture, firewall layers, guardrails, and fifteen problems diagnosed and fixed |
| Code | [Scripts](./scripts/): consistent VM baselines and restores, safe shutdown, keyring-based authentication, a read-only permission check |

## How it works

**Endpoint and recovery.** `win11-ep01` runs on its own lab network. This network reaches the internet only through a VPN with a kill switch, and it cannot reach any other private network. [Baseline scripts](./scripts/) capture the disk, the UEFI variables, the TPM state and the VM definition together, and restore them as one unit. Thus, every exercise starts from the same known state.

**Detection as code.** Each [`lab-` rule](./detections/) exists because an exercise showed a gap. Before I deploy a rule, I do three checks. I unit-test it on real lab events, replay it over the exercise that exposed the gap, and search days of telemetry for false positives. In the repository, CI checks each rule against the current ATT&CK release, runs its tests offline, and converts its Sigma version to Splunk SPL and Elastic ES|QL.

**The AI operator.** The operator has three guardrail layers, and each one works independently:

- Rules of engagement (investigate and recommend, never respond).
- Claude Code tool permissions.
- The LimaCharlie identity, which is the layer that enforces.

The operator works to a written evidence standard. Each claim has a label: observed, inferred or unknown. The operator logs every query with its time range and result count, including queries with no results. It can give the verdict "inconclusive" when a source is missing. Its rules change only through pull requests that I review.

**Automated first-pass triage.** Every five minutes, a systemd timer looks for cases that are new or have grown. For each case, it starts a headless AI triage that has no file, shell or web tools, only twelve named LimaCharlie read tools. The guardrails are a read-only pre-flight check, a kill-switch file, a 40-turn cap, a $1 budget per case, and at most 3 cases per run and 40 runs a day. In backtests, each case cost $0.13 to $0.17. ([Details and code](./triage/))

**Blind exercises.** I write a private answer key of seven steps and run them from a fresh baseline, while the host logs the session for exact timing. The operator investigates without seeing the key. Then I reveal the key and score coverage, autonomy and verdict agreement.

## What the numbers do and don't show

- **Development, not validation.** The person who wrote the rules also designed all four exercises, and each exercise tested variants of what the previous one missed. The trend shows that the lab improved on its own set of techniques, not general detection ability. Blindness also leaked twice: a script name in exercise 03 and a pasted run-sheet row in exercise 04 told the operator that it was a test. No technical finding relied on either.
- **Two different AI measurements.** The "found" row comes from the interactive operator, which I ask to review the whole session. Automated triage sees only the steps that raised an alert, and I have not measured its live time to triage yet.
- **Agreement is not quality.** In exercise 01, the operator disagreed with me because the telemetry it needed did not exist. That was the right call.
- **Autonomy is capped by design.** The operator cannot act, so its best possible containment or eradication score means "recommended the right action".
- **Portable rules are syntax-checked only.** CI proves that the Splunk and Elastic queries are generated and valid, not that they return the same results on those platforms' data.
- **Small and single.** The exercises have 28 steps in total, one Windows endpoint, one sensor and one analyst. I measured Defender's 5007 timing on one Windows build and one Defender platform version.

## What's next

1. **Exercise 05, a frozen validation run.** From the start of preparation, I will not change any rule or the operator. The exercise will use techniques not used before, plus one benign lookalike step to test for over-escalation. It will also plant a prompt-injection string in the telemetry. I will record every miss before I fix anything.
2. **A live measurement of time to triage**, reported separately from the interactive operator's results.
3. **A degraded-evidence test:** I will remove a telemetry source on purpose and check that the operator answers "inconclusive" instead of guessing.
4. **A Linux endpoint** and cross-platform rules.

*Tools: LimaCharlie EDR, Microsoft Defender, Sysmon, Windows event logs, PowerShell, Claude Code with MCP, Sigma and pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, OVMF and swtpm, Btrfs, nftables and UFW, systemd, Bash, Python, GitHub Actions.*
