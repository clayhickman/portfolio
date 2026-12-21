# Detections

[![Detections](https://github.com/clayhickman/portfolio/actions/workflows/detections.yml/badge.svg?branch=main)](https://github.com/clayhickman/portfolio/actions/workflows/detections.yml)

| Custom rules | Test cases | Expected matches | Expected non-matches | Documented gaps |
| --- | --- | --- | --- | --- |
| 10 | 65 | 30 | 27 | 8 |

Counts from the generated coverage table, reviewed December 21, 2026.

This folder implements detection-as-code for Windows endpoint telemetry. It contains ten custom LimaCharlie rules and 65 associated test cases. Each rule documents its ATT&CK mapping, telemetry requirements, known limitations, false-positive considerations and validation history.

The CI pipeline performs offline regression testing, validates ATT&CK mappings against a pinned release, and generates cross-platform queries through Sigma. Tests for known detection gaps preserve visibility into unresolved limitations.

This folder holds the custom LimaCharlie detection and response (D&R) rules from the [Agentic SecOps Lab](../), kept as code. I wrote each rule after a purple-team exercise showed a gap and tested it in LimaCharlie before it went live. Here, CI tests it again on every change.

**Coverage:** [generated/coverage.md](./generated/coverage.md) · **ATT&CK Navigator layer:** [generated/attack-navigator-layer.json](./generated/attack-navigator-layer.json) (open it in the [Navigator](https://mitre-attack.github.io/attack-navigator/) with "Open Existing Layer")

| Rule | ATT&CK | Source | Why it exists |
| --- | --- | --- | --- |
| [`lab-win-run-key-added-with-reg`](./rules/lab-win-run-key-added-with-reg.yaml) | T1547.001 | Process creation | The Run key persistence in exercise 01 raised no alert |
| [`lab-win-rundll32-proxy-launcher`](./rules/lab-win-rundll32-proxy-launcher.yaml) | T1218.011 | Process creation | The `rundll32` proxy launch in exercise 01 raised no alert |
| [`lab-win-defender-exclusion-added`](./rules/lab-win-defender-exclusion-added.yaml) | T1685 | Defender event 5007 | The Defender exclusion in exercise 01 left no trace at all |
| [`lab-win-defender-exclusion-registry-write`](./rules/lab-win-defender-exclusion-registry-write.yaml) | T1685 | Registry write | The same gap, from a second, independent source |
| [`lab-win-defender-exclusion-via-powershell`](./rules/lab-win-defender-exclusion-via-powershell.yaml) | T1685 | PowerShell 4104 | The only source that names the user: for the other two sources, Defender logs itself as the writer |
| [`lab-win-powershell-execution-policy-changed`](./rules/lab-win-powershell-execution-policy-changed.yaml) | T1059.001 | Registry write and delete | Exercises 01 and 02 changed the execution policy with no alert. In exercise 03, the rule detected the change but missed the restore, which deletes the value. Now the rule also matches deletes |
| [`lab-win-powershell-bypass-file-from-temp`](./rules/lab-win-powershell-bypass-file-from-temp.yaml) | T1059.001 | Process creation | Exercise 02 ran a script from `%TEMP%` with `-ExecutionPolicy Bypass`, and nothing alerted on the launch. Exercise 04 used the documented `-Command` gap. v2 matches the script anywhere on the command line |
| [`lab-win-run-key-write-any-process`](./rules/lab-win-run-key-write-any-process.yaml) | T1547.001 | Registry write | Exercise 03 wrote a Run value with PowerShell `New-ItemProperty`. The `reg.exe` rule could not see it |
| [`lab-win-run-key-via-powershell`](./rules/lab-win-run-key-via-powershell.yaml) | T1547.001 | PowerShell 4104 | Names the user and session for the same write, which the registry event cannot do |
| [`lab-win-defender-platform-changed`](./rules/lab-win-defender-platform-changed.yaml) | T1685 | Process creation | A health check, not an attack alert. In exercise 04, when Defender updated itself, the sensor held back the Defender event log and delivered it only after a reboot, about 3.5 hours later. Until then, the event 5007 rule had no data to match |

The three exclusion rules overlap by design. In exercise 02, an exclusion that existed for only 318 ms produced no event 5007, so the first rule could not see it. The registry rule caught it.

The Run-key rules follow the same pattern. One rule watches the registry effect, which any tool produces. Tool-specific rules on top of it identify who did it.

## Layout

```
rules/       one file per rule: metadata, the LimaCharlie rule as deployed, unit tests
sigma/       the same logic as portable Sigma rules
generated/   coverage table, ATT&CK Navigator layer, Splunk SPL and Elastic ES|QL (do not edit)
tools/       validate.py (the CI checks), dr_eval.py (offline rule evaluator), pinned requirements
```

Each rule file records its ATT&CK techniques, data sources, false positives, **known gaps**, and history (which exercise exposed the gap, how I tested the rule, and how it performed). The `rule` block is the rule as deployed in LimaCharlie, and you can copy it into LimaCharlie unchanged.

## How rules are tested

**Before deployment, in LimaCharlie.**

1. **Unit tests** for each rule with `test_dr_rule_events`: real lab events fetched by atom ID, plus ordinary events as negatives.
2. **Replay** with `replay_dr_rule` over the exercise session that exposed the gap (for example, the exercise 01 session for the two process rules). Each rule had to match its one known event and nothing else. Replay skips oversized events, such as large PowerShell script blocks, so I checked its processed count against an LCQL count of the same window.
3. **False-positive check** with LCQL for the PowerShell rule. This check led the rule to exclude Defender's own module code.

**On every change, in CI** ([workflow](../../../.github/workflows/detections.yml)), with no LimaCharlie credentials:

1. Schema checks: names, required fields, status, ATT&CK ID format.
2. ATT&CK checks against a pinned MITRE ATT&CK release (20.1, checksum verified). Each technique must exist and must not be revoked or deprecated.
3. Unit tests: the tests in each rule file run through [`dr_eval.py`](./tools/dr_eval.py). This is an offline evaluator for the D&R operators that these rules use. Tests marked `known_gap` document evasions that the rule is known to miss. They assert the miss, so a change that closes a gap shows up in review.
4. Sigma checks: each Sigma rule must parse, pass the pySigma validators, and carry the same ATT&CK techniques as its LimaCharlie rule.
5. Conversion: CI converts the Sigma rules to Splunk SPL and Elastic ES|QL. CI fails if the committed `generated/` files are out of date.

Each test event has a label for its origin:

- **lab event**: taken from lab telemetry, trimmed to the fields that the rule reads, with identifiers removed.
- **reconstructed**: a lab event whose value was shortened in the investigation notes and completed by hand.
- **synthetic**: written to test an edge case.

Run the checks locally:

```
cd labs/agentic-secops-lab/detections
python -m venv .venv && . .venv/bin/activate
pip install -r tools/requirements.txt
curl -sSfLo /tmp/enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
python tools/validate.py --attack-data /tmp/enterprise-attack.json          # writes generated/
python tools/validate.py --attack-data /tmp/enterprise-attack.json --check  # what CI runs
```

## Limits

- `dr_eval.py` covers only the operators that these rules use (`and`, `or`, `is`, `contains`, `starts with`, `ends with`, `matches`, `exists`, `is windows`, `not`, `case sensitive`). It rejects any other operator, so a rule cannot pass by accident. LimaCharlie's own rule test is the reference, and every rule passed it before deployment.
- The Sigma versions are translations, not exports. The field names follow the Sigma Windows taxonomy (`Image`, `CommandLine`, `TargetObject`, `ScriptBlockText`, `NewValue`), and their behavior on another platform depends on that platform's log pipeline. In Elastic ES|QL, `like` is case-sensitive, unlike in the LimaCharlie rules and Splunk.
- The LimaCharlie rule for registry writes sees Defender (`MsMpEng.exe`) as the writer. The Sigma version matches any writer.

## ATT&CK note

I wrote the exclusion rules on 2026-12-09 against T1562.001 (Impair Defenses: Disable or Modify Tools). When I moved the rules into this repository, the ATT&CK check failed. ATT&CK revoked T1562.001 and replaced it with **T1685 Disable or Modify Tools** under the new Defense Impairment tactic. The rules now use T1685 and keep the old ID under `attack_previous`. The lab's investigation reports keep the IDs they were written with.
