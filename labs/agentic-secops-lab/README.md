# Agentic SecOps Lab

The Agentic SecOps Lab is a reproducible security operations environment for building, testing and measuring AI-assisted incident investigation.

It combines LimaCharlie endpoint detection and response (EDR), a monitored Windows 11 endpoint and a Claude Code investigation agent, the "AI operator". A separate automated workflow gives each new or updated alert case a first-pass triage.

The AI operator works through a restricted set of tools and a dedicated read-only LimaCharlie identity. It investigates events, correlates telemetry and recommends responses. I decide the verdict, take every response action and close every case.

I test the system in blind purple-team exercises. Each one starts from a known endpoint baseline and follows a private answer key. Afterward, I compare the alerts and the AI's report with what I actually did. The exercises measure three things:

1. **Detection coverage** across several telemetry sources.
2. **Investigation quality**, including whether the AI finds activity that raised no alert.
3. **Agent reliability** with restricted permissions and incomplete evidence.

Across four exercises, alerts fired on 17 of 28 attack steps, and the AI operator found 25. Each miss led to a new detection rule, a new operator instruction or a better test plan.

*Status, 21 December 2026: four exercises run and scored, and automated triage running. Exercise 05 is next. It will be the first validation run: I will freeze the rules and the operator before I prepare it, and use techniques the lab has not tested.*

## At a glance

| | |
| --- | --- |
| **Endpoint** | Windows 11 Pro on KVM/libvirt with UEFI Secure Boot firmware and a virtual TPM; Defender and PowerShell script block logging. Sysmon is installed, but LimaCharlie does not collect its log yet |
| **Telemetry** | LimaCharlie EDR: process, network, DNS and full registry events, plus the Defender and PowerShell event logs |
| **Detections** | Ten custom rules (nine attack detections, one telemetry health check) mapped to MITRE ATT&CK v20.1, with 65 test cases, Sigma versions and CI. They run alongside the vendor's managed rules |
| **AI operator** | Claude Code through the LimaCharlie Model Context Protocol (MCP) server. LimaCharlie permissions enforce read-only access, Claude Code tool permissions restrict it further, and written rules of engagement guide its behavior |
| **Automated triage** | A Python runner on a five-minute timer picks up new or updated cases and starts an unattended, read-only investigation with cost and turn limits. Each one returns a structured verdict: escalate, known-benign or inconclusive. [Design, guardrails and code](./triage/) |
| **Method** | Blind purple-team exercises scored against a private answer key for alert coverage, AI findings, autonomy in each incident-response phase, and agreement with my verdict |

## How it fits together

```mermaid
flowchart LR
    subgraph host["Linux host · KVM/libvirt · segmented networks, VPN-only egress"]
        ep["win11-ep01<br/>Windows 11 · Defender<br/>LimaCharlie sensor"]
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

The AI operator and the automated triage share a LimaCharlie identity that can read sensors, events, detections, rules and cases but cannot change them. Endpoint isolation, rule changes and case changes stay with me.

## Results

| | Ex 01 (8 Dec) | Ex 02 (9 Dec) | Ex 03 (15 Dec) | Ex 04 (18 Dec) |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 (5 had a rule meant to catch them) | 6 of 7 (all 6 that had a rule meant to catch them) |
| Attack steps the AI operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |
| Operator's verdict matched mine | No (it correctly left authorization open, because the telemetry could not settle it) | Yes | Yes | Yes |

In exercise 03, two of the seven steps had no rule on purpose, to test whether the operator finds activity that raises no alert.

These are development results, not a validation: I designed each exercise around what the previous one missed. Before you quote the numbers, read [what the numbers do and don't show](#what-the-numbers-do-and-dont-show).

## Three findings

**An overprivileged AI identity, exposed by a planned boundary test.** The AI operator followed its rules of engagement and refused my first request to isolate the endpoint. To test the platform's own block, I then approved one isolation call and expected LimaCharlie to reject it. LimaCharlie accepted it, and the endpoint went offline. I had created the operator's API key under my owner account, so the key had owner permissions, and the written instructions had been the only working control.

I replaced the key with one from a dedicated read-only user and moved it into the OS keyring, behind a helper that issues short-lived tokens. I also wrote a [pre-flight check](./scripts/lc-operator-check) that flags known unsafe permissions. On the retest, LimaCharlie rejected the call with `401 missing permission sensor.task`. Instructions guide an agent, but permissions limit it. ([Incident write-up](./RUNBOOK.md#incident-the-read-only-ai-operator-isolated-the-endpoint))

**A 318 ms Defender exclusion that Defender never logged.** Attackers add exclusions so that Defender ignores their files. In exercise 02, a script added one and removed it 318 ms later. Defender wrote no event 5007, so the rule on that log had nothing to match. I had written three rules on independent sources (the Defender log, the registry and PowerShell script blocks), and the registry rule fired.

I later measured the timing on this endpoint: an exclusion that lasted 548 ms was logged, and one that lasted 420 ms was not. That result covers one Windows build and one Defender platform version. ([Rules](./detections/))

**A missing alert that was a telemetry failure, not a rule failure.** In exercise 04, a Defender exclusion raised no event 5007 alert. The operator saw that no Defender events had arrived since a Defender platform update three minutes earlier, while other logs kept arriving. It reported the cause as unknown and asked for the endpoint's own log.

That log showed that Defender had recorded every event. A comparison of record numbers showed that delivery stopped during the update: the LimaCharlie sensor was holding back that one channel. It delivered the events about 3.5 hours later, after a reboot. Three fixes followed: a new baseline with Defender already updated, a health-check rule that flags platform updates, and an operator instruction to compare record numbers when a log goes quiet. ([The operator's report](./investigations/2026-12-18-exercise-04-investigation.md))

## Start here

| If you have | Read |
| --- | --- |
| 5 minutes | [Case study](./CASE-STUDY.md): the question, the design, results and six findings |
| 15 minutes | [Exercise 04 investigation](./investigations/2026-12-18-exercise-04-investigation.md): the AI operator's report, written blind and then updated twice. It found all seven steps and traced a silent collection failure. Or [exercise 02](./investigations/2026-12-09-exercise-02-investigation.md), with an 88-entry query log and the operator's own miss |
| AI automation interest | [Automated triage](./triage/): the scheduled, headless, read-only triage runner, its prompt, its permission profile and its eleven guardrails |
| Detection engineering interest | [Detection rules](./detections/): rules as code with tests, known gaps, Sigma, Splunk and Elastic output, and CI |
| Infrastructure interest | [Build runbook](./RUNBOOK.md): architecture, firewall layers, guardrails, and fifteen problems diagnosed and fixed |
| Code | [Scripts](./scripts/): consistent VM baselines and restores, safe shutdown, keyring-based authentication, a pre-flight check for unsafe permissions |

## How it works

**Endpoint and recovery.** `win11-ep01` runs on its own lab network. This network reaches the internet only through a VPN with a kill switch, and it cannot reach any other private network. [Baseline scripts](./scripts/) capture the disk, the UEFI variables and the TPM state together, and restore them as one unit. They also save a copy of the VM definition for reference, but the restore does not apply it. Thus, every exercise starts from a known baseline.

**Detection as code.** Each [`lab-` rule](./detections/) exists because an exercise showed a gap. Before I deploy a rule, I do three checks. I unit-test it on real lab events, replay it over the exercise that exposed the gap, and search days of telemetry for false positives. In the repository, CI checks each rule against the current ATT&CK release, runs its tests offline, and converts its Sigma version to Splunk SPL and Elastic ES|QL.

**The AI operator.** The operator has three guardrail layers. One guides its behavior, and two enforce limits:

- **Rules of engagement** tell the model to investigate and recommend, never to respond. They are instructions, not access control.
- **Claude Code tool permissions** block or ask before specified tools and commands.
- **The LimaCharlie identity** has read-only permissions, so the platform rejects changes even if the other two layers fail.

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

*Tools: LimaCharlie EDR, Microsoft Defender, Sysmon (installed, not yet collected), Windows event logs, PowerShell, Claude Code with MCP, Sigma and pySigma, MITRE ATT&CK, Atomic Red Team, KVM/QEMU/libvirt, OVMF and swtpm, Btrfs, nftables and UFW, systemd, Bash, Python, GitHub Actions.*
