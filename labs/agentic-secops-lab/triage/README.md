# Automated first-pass triage

In the [Agentic SecOps Lab](../), the AI operator does a first triage of each new alert case in some minutes. No person is in the loop, and the AI cannot change anything. The operator returns a short triage note and a verdict. I read the note and decide. Then I close or investigate the case.

*Status, 21 December 2026: in operation at intervals of 5 minutes since 19 December. Backtested on two older cases. I did not measure the live time to triage yet; exercise 05 is the first planned measurement.*

## How it works

```mermaid
flowchart LR
    t["systemd timer<br/>every 5 min"] --> r["lc-triage-run"]
    r --> p{"Kill switch off and<br/>identity read-only?"}
    p -- no --> stop["stop, do nothing"]
    p -- yes --> g{"Case new or grown,<br/>stable 5 min?"}
    g -- "yes, max 3 per tick" --> c["Headless Claude Code<br/>no built-in tools<br/>12 LimaCharlie read tools<br/>40 turns, $1 cap"]
    c -- "structured result" --> n["Triage note + ledger line<br/>desktop alert unless known-benign"]
    n --> me(["Analyst decides<br/>and closes the case"])
```

1. A [systemd user timer](./systemd/) starts [`lc-triage-run`](./lc-triage-run) at intervals of 5 minutes.
2. The runner stops immediately if a kill-switch file exists, or if the read-only permission check ([`lc-operator-check`](../scripts/lc-operator-check)) does not pass.
3. The runner lists LimaCharlie cases and selects the cases that are new or have more detections. It waits until the detection count of a case stays the same for 5 minutes, because new events become searchable only after some minutes.
4. For each case, the runner starts Claude Code headless (`claude -p`) with the [triage prompt](./TRIAGE.md), the case record and its time window. The run has **no file, shell, web or agent tools**. It loads only twelve named LimaCharlie read tools. The runner removes all other tools of the MCP server (approximately 500, with write tools) from the context of the model.
5. The model returns a [structured result](./result.schema.json): verdict, confidence, priority, detection IDs, query count and the note. The runner writes the files, not the model.

## Guardrails

| # | Guardrail | Enforced by |
| --- | --- | --- |
| G1 | Same read-only LimaCharlie identity as the interactive operator. Each tick starts with the permission check, and stops if the check does not pass | LimaCharlie; runner |
| G2 | No built-in tools (`--tools ""`), `--permission-mode dontAsk` (deny instead of prompt), only the project's settings, only the LimaCharlie MCP server | Claude Code; runner |
| G3 | Allow list of twelve read tools ([`settings.triage.json`](./settings.triage.json)). The list does not include replay, rule tests or write tools, thus they are denied | Claude Code |
| G4 | Telemetry is untrusted. If text in an event looks like an instruction, the run reports it as an indicator and must give `escalate`. With G2 and G3, a hijacked run can only read LimaCharlie and return an incorrect note | Prompt; tool list |
| G5 | Careful verdicts: `known-benign` needs a process-tree match to a named known-benign entry, and no state change that a lab rule covers. If not, the runner records `escalate`. The AI never changes cases | Runner; prompt; LimaCharlie |
| G6 | Limits: 40 turns and an estimated budget of $1 for each run, 13-minute timeout, a maximum of 3 cases for each tick, **a maximum of 40 Claude runs for each UTC day**, 3 attempts for each case revision. Thus, the maximum cost is approximately $40 each day | Claude Code; runner; systemd |
| G7 | Kill switch: a `PAUSE` file, or a disabled timer | Runner; systemd |
| G8 | New context for each run, no memory between runs | Claude Code |
| G9 | Full transcript of each run kept for audit | Runner |
| G10 | Nothing goes out of the laptop automatically: no git, web or messages. Desktop notifications show only case number, verdict and priority | Tool list; runner |
| G11 | The run cannot read exercise answer keys | Settings |

## What it measures

Each triage adds a ledger line with the detection times, the pickup time and the finish time. This gives these measurements:

- **Time to triage** = triage finished − first detection, divided into pickup delay and triage duration. I report the median and 90th percentile for each exercise.
- **Escalation recall**: of the cases that have an answer-key step, the number that the triage marked `escalate`.
- **Verdict agreement** with my final decision. I score it.
- **Cost and turns** for each case.

## Results so far

| Test | Result |
| --- | --- |
| Backtest 1 | Guardrails operated (only allowed tools called), but the model saw approximately 500 tools and cost $0.89 for one case. Repaired: all tools that are not allowed are removed from its context |
| Backtest 2 | Two older cases, both correctly escalated, at $0.17 and $0.13. Prompt changed: it now requires the model to follow each detection to the root of its session |
| Live | In operation since 19 December. Not yet measured against a blind exercise |

## Limits to keep in mind

- **It sees only the steps that raised an alert.** Triage starts from a case. Thus, an attack step that raised no detection never gets to the triage. The "steps found" results of the interactive operator in the [case study](../CASE-STUDY.md) come from a different setup. In that setup, I tell the operator to examine a full session. Do not read those results as triage results.
- **Cost is an estimate.** The $1 limit is an estimate that Claude Code calculates on the client. It is not a billing limit.
- **The design includes prompt injection, but I did not test it yet.** Exercise 05 will put a string that looks like an instruction in the telemetry, to test G4.

## Files

| File | Purpose |
| --- | --- |
| [`lc-triage-run`](./lc-triage-run) | Runner: pre-flight, gate, headless run, ledger, notifications (Python, standard library only) |
| [`TRIAGE.md`](./TRIAGE.md) | Triage prompt: steps, verdict rules, untrusted-data rule, note format. It adds to the private rules of engagement of the operator (`CLAUDE.md`). The [runbook](../RUNBOOK.md#ai-operator) gives a summary of these rules |
| [`settings.triage.json`](./settings.triage.json) | Claude Code permission profile: twelve LimaCharlie read tools allowed, all other tools denied |
| [`result.schema.json`](./result.schema.json) | JSON Schema for the structured result |
| [`systemd/`](./systemd/) | User service and timer |

The organization ID is in an environment file outside the repository. The LimaCharlie credential stays in the OS keyring behind [`lc-mcp-headers`](../scripts/lc-mcp-headers). No file in this folder has an identifier or a secret.
