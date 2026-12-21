# Automated First-Pass Alert Triage

This component provides unattended, AI-assisted investigation of new or updated LimaCharlie alert cases.

A Python runner checks the operator's permissions for recognized unsafe grants, identifies eligible cases and starts a headless Claude Code investigation with a restricted set of twelve read-only MCP tools. Each investigation returns a structured triage result with a verdict, confidence level, priority, supporting evidence and investigation notes.

The operator cannot contain endpoints, modify detection rules or change case status. The human analyst reviews each result and retains responsibility for escalation, remediation and case closure.

The runner also enforces execution limits, tracks case revisions, records investigation costs and retains transcripts for audit.

**Status:** Operational since December 19, 2026. Before that date, two historical case evaluations produced correct escalation decisions at estimated costs of $0.13 and $0.17. Live triage performance has not yet been measured during a blind validation exercise.

| Implemented capability | Engineering value |
| --- | --- |
| Restricted allowlist of 12 tools | Minimizes agent capabilities |
| Pre-flight permission check | Flags recognized unsafe permissions |
| Structured JSON output | Enables programmatic handling of investigation results |
| Case revision tracking | Prevents unnecessary repeat investigations |
| Retry limits | Controls repeated execution failures |
| Execution and cost limits | Controls resource consumption |
| Transcript retention | Supports audit and troubleshooting |
| Conservative verdict handling | Reduces inappropriate case dismissal |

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

1. A [systemd user timer](./systemd/) starts [`lc-triage-run`](./lc-triage-run) every 5 minutes.
2. The runner stops immediately if a kill-switch file exists, or if the permission check ([`lc-operator-check`](../scripts/lc-operator-check)) does not pass. The check looks for known unsafe permissions. It does not compare the identity with a strict allow list.
3. The runner lists LimaCharlie cases and picks the ones that are new or have gained detections. It waits until a case's detection count has been stable for 5 minutes, because new events take a few minutes to become searchable.
4. For each case, the runner starts Claude Code headless (`claude -p`) with the [triage prompt](./TRIAGE.md), the case record and its time window. The run has **no file, shell, web or agent tools**. It loads only twelve named LimaCharlie read tools. The runner removes every other tool that the MCP server offers (about 500, including write tools) from the model's context.
5. The model returns a [structured result](./result.schema.json): verdict, confidence, priority, detection IDs, query count and the note. The runner writes the files, not the model.

## Guardrails

| # | Guardrail | Enforced by |
| --- | --- | --- |
| G1 | Same read-only LimaCharlie identity as the interactive operator. Each tick starts with the permission check and stops unless it passes | LimaCharlie; runner |
| G2 | No built-in tools (`--tools ""`), `--permission-mode dontAsk` (deny instead of prompt), only the project's settings, only the LimaCharlie MCP server | Claude Code; runner |
| G3 | Allow list of twelve read tools ([`settings.triage.json`](./settings.triage.json)). Replay, rule tests and every write tool are left off the list, so they are denied | Claude Code |
| G4 | Telemetry is untrusted. If text in an event reads like an instruction, the run reports it as an indicator and the verdict must be `escalate`. With G2 and G3, a hijacked run can only read LimaCharlie and return a wrong note | Prompt; tool list |
| G5 | Conservative verdicts: `known-benign` needs a process-tree match to a named known-benign entry, and no state change that a lab rule covers. If the model gives no named entry, the runner records `escalate`. The AI never changes cases | Runner; prompt; LimaCharlie |
| G6 | Limits: 40 turns and a $1 estimated budget per run, 13-minute timeout, at most 3 cases per tick, **at most 40 Claude runs per UTC day**, 3 attempts per case revision. The worst case is therefore about $40 a day | Claude Code; runner; systemd |
| G7 | Kill switch: a `PAUSE` file, or disabling the timer | Runner; systemd |
| G8 | Fresh context for every run, no memory between runs | Claude Code |
| G9 | Full transcript of each run kept for 30 days for audit | Runner |
| G10 | The run has no web, messaging or Git publishing tools. It sends data only to the two cloud services that it needs: Claude and LimaCharlie. Desktop notifications carry only the case number, verdict and priority | Tool list; runner |
| G11 | The run cannot read exercise answer keys | Settings |

## What it measures

Each triage appends a ledger line with the detection times, the pickup time and the finish time. This gives these measurements:

- **Time to triage** = triage finished − first detection, split into pickup delay and triage duration. I report the median and 90th percentile for each exercise.
- **Escalation recall**: of the cases that hold an answer-key step, how many the triage marked `escalate`.
- **Verdict agreement** with my final call, which I score.
- **Cost and turns** per case.

## Results so far

| Test | Result |
| --- | --- |
| Backtest 1 | Guardrails held (only allowed tools called), but the model saw about 500 tools and cost $0.89 for one case. Fixed by removing every tool that is not allowed from its context |
| Backtest 2 | Two earlier cases, both correctly escalated, at $0.17 and $0.13. Prompt tightened: it now requires tracing each detection to its session root |
| Live | Running since 19 December. Not yet measured against a blind exercise |

## Limits to keep in mind

- **It only sees what alerted.** Triage starts from a case, so an attack step that raised no detection never reaches it. The interactive operator's "steps found" results in the [case study](../CASE-STUDY.md) come from a different setup, where I ask it to review a whole session. Do not read them as triage results.
- **Cost is an estimate.** The $1 cap is Claude Code's client-side estimate, not a billing limit.
- **Prompt injection is designed for but not yet tested.** Exercise 05 will plant an instruction-like string in telemetry to test G4.

## Files

| File | Purpose |
| --- | --- |
| [`lc-triage-run`](./lc-triage-run) | Runner: pre-flight, gate, headless run, ledger, notifications (Python, standard library only) |
| [`TRIAGE.md`](./TRIAGE.md) | Triage prompt: steps, verdict rules, untrusted-data rule, note format. It builds on the operator's private rules of engagement (`CLAUDE.md`), which the [runbook](../RUNBOOK.md#ai-operator) summarizes |
| [`settings.triage.json`](./settings.triage.json) | Claude Code permission profile: twelve LimaCharlie read tools allowed, all other tools denied |
| [`result.schema.json`](./result.schema.json) | JSON Schema for the structured result |
| [`systemd/`](./systemd/) | User service and timer |

The organization ID lives in an environment file outside the repository, and the LimaCharlie credential stays in the OS keyring behind [`lc-mcp-headers`](../scripts/lc-mcp-headers). No file in this folder holds an identifier or a secret.
