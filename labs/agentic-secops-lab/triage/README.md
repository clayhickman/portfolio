# Automated first-pass triage

Every new alert case in the [Agentic SecOps Lab](../) gets a first look from the AI operator within minutes, with no human in the loop and no way for the AI to change anything. The operator returns a short triage note and a verdict. I read the note, decide, and close or investigate the case.

*Status, 21 December 2026: running every 5 minutes since 19 December. Backtested on two earlier cases. Live time to triage has not been measured yet; exercise 05 is the first planned measurement.*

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
2. The runner stops at once if a kill-switch file exists, or if the read-only permission check ([`lc-operator-check`](../scripts/lc-operator-check)) does not pass.
3. It lists LimaCharlie cases and picks those that are new or have gained detections, once their detection count has been stable for 5 minutes (new events take a few minutes to become searchable).
4. For each, it starts Claude Code headless (`claude -p`) with the [triage prompt](./TRIAGE.md), the case record and its time window. The run has **no file, shell, web or agent tools at all**; only twelve named LimaCharlie read tools are loaded, and every other tool the MCP server offers (about 500, including write tools) is removed from the model's context.
5. The model returns a [structured result](./result.schema.json): verdict, confidence, priority, detection IDs, query count and the note. The runner, not the model, writes the files.

## Guardrails

| # | Guardrail | Enforced by |
| --- | --- | --- |
| G1 | Same read-only LimaCharlie identity as the interactive operator. Every tick starts with the permission check and stops unless it passes | LimaCharlie; runner |
| G2 | No built-in tools (`--tools ""`), `--permission-mode dontAsk` (deny instead of prompt), only the project's settings, only the LimaCharlie MCP server | Claude Code; runner |
| G3 | Allow list of twelve read tools ([`settings.triage.json`](./settings.triage.json)). Replay, rule tests and every write tool are denied by omission | Claude Code |
| G4 | Telemetry is untrusted. Text in an event that reads like an instruction is reported as an indicator and forces `escalate`. With G2 and G3, a hijacked run can only read LimaCharlie and return a wrong note | Prompt; tool list |
| G5 | Conservative verdicts: `known-benign` needs a process-tree match to a named known-benign entry and no state change a lab rule covers; otherwise the runner records `escalate`. The AI never changes cases | Runner; prompt; LimaCharlie |
| G6 | Limits: 40 turns and a $1 estimated budget per run, 13-minute timeout, at most 3 cases per tick, **at most 40 Claude runs per UTC day**, 3 attempts per case revision. Worst case is therefore about $40 a day | Claude Code; runner; systemd |
| G7 | Kill switch: a `PAUSE` file, or disabling the timer | Runner; systemd |
| G8 | Fresh context every run, no memory between runs | Claude Code |
| G9 | Full transcript of every run kept for audit | Runner |
| G10 | Nothing leaves the laptop on its own: no git, web or messages. Desktop notifications carry only case number, verdict and priority | Tool list; runner |
| G11 | Exercise answer keys are unreadable to the run | Settings |

## What it measures

Each triage appends a ledger line with the detection times, pickup time and finish time, so:

- **Time to triage** = triage finished − first detection, split into pickup delay and triage duration. Reported as median and 90th percentile per exercise.
- **Escalation recall**: of the cases that hold an answer-key step, how many were marked `escalate`.
- **Verdict agreement** with my final call, scored by me.
- **Cost and turns** per case.

## Results so far

| Test | Result |
| --- | --- |
| Backtest 1 | Guardrails held (only allowed tools called), but the model saw about 500 tools and cost $0.89 for one case. Fixed by removing every non-allowed tool from its context |
| Backtest 2 | Two earlier cases, both correctly escalated, at $0.17 and $0.13. Prompt tightened to require tracing each detection to its session root |
| Live | Running since 19 December. Not yet measured against a blind exercise |

## Limits to keep in mind

- **It only sees what alerted.** Triage starts from a case, so an attack step that raised no detection never reaches it. The interactive operator's "steps found" results in the [case study](../CASE-STUDY.md) come from a different setup, where I ask it to review a whole session, and should not be read as triage results.
- **Cost is an estimate.** The $1 cap is Claude Code's client-side estimate, not a billing limit.
- **Prompt injection is designed for, not yet tested.** Exercise 05 plants an instruction-like string in telemetry to test G4.

## Files

| File | Purpose |
| --- | --- |
| [`lc-triage-run`](./lc-triage-run) | Runner: pre-flight, gate, headless run, ledger, notifications (Python, standard library only) |
| [`TRIAGE.md`](./TRIAGE.md) | Triage prompt: steps, verdict rules, untrusted-data rule, note format. It builds on the operator's private rules of engagement (`CLAUDE.md`), summarised in the [runbook](../RUNBOOK.md#ai-operator) |
| [`settings.triage.json`](./settings.triage.json) | Claude Code permission profile: twelve LimaCharlie read tools allowed, everything else denied |
| [`result.schema.json`](./result.schema.json) | JSON Schema for the structured result |
| [`systemd/`](./systemd/) | User service and timer |

The organization ID lives in an environment file outside the repository, and the LimaCharlie credential stays in the OS keyring behind [`lc-mcp-headers`](../scripts/lc-mcp-headers). Nothing here holds an identifier or a secret.
