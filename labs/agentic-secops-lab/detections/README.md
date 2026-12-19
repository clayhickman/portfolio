# Detections

The custom LimaCharlie detection and response (D&R) rules deployed in the [Agentic SecOps Lab](../CASE-STUDY.md), kept as code. Each rule was written after a purple-team exercise showed a gap. Each was tested in LimaCharlie before it went live, and is tested again here by CI on every change.

**Coverage:** [generated/coverage.md](./generated/coverage.md) · **ATT&CK Navigator layer:** [generated/attack-navigator-layer.json](./generated/attack-navigator-layer.json) (open it in the [Navigator](https://mitre-attack.github.io/attack-navigator/) with "Open Existing Layer")

| Rule | ATT&CK | Source | Why it exists |
| --- | --- | --- | --- |
| [`lab-win-run-key-added-with-reg`](./rules/lab-win-run-key-added-with-reg.yaml) | T1547.001 | Process creation | Exercise 01's Run key persistence raised no alert |
| [`lab-win-rundll32-proxy-launcher`](./rules/lab-win-rundll32-proxy-launcher.yaml) | T1218.011 | Process creation | Exercise 01's `rundll32` proxy launch raised no alert |
| [`lab-win-defender-exclusion-added`](./rules/lab-win-defender-exclusion-added.yaml) | T1685 | Defender event 5007 | Exercise 01's Defender exclusion left no trace at all |
| [`lab-win-defender-exclusion-registry-write`](./rules/lab-win-defender-exclusion-registry-write.yaml) | T1685 | Registry write | The same gap, from a second, independent source |
| [`lab-win-defender-exclusion-via-powershell`](./rules/lab-win-defender-exclusion-via-powershell.yaml) | T1685 | PowerShell 4104 | The only source that names the user: Defender logs itself as the writer of the other two |
| [`lab-win-powershell-execution-policy-changed`](./rules/lab-win-powershell-execution-policy-changed.yaml) | T1059.001 | Registry write and delete | Exercises 01 and 02 changed the execution policy with no alert. Exercise 03 caught the change but missed the restore, which deletes the value; the rule now matches deletes too |
| [`lab-win-powershell-bypass-file-from-temp`](./rules/lab-win-powershell-bypass-file-from-temp.yaml) | T1059.001 | Process creation | Exercise 02 ran a script from `%TEMP%` with `-ExecutionPolicy Bypass` and nothing alerted on the launch. Exercise 04 used the documented `-Command` gap; v2 matches the script anywhere on the command line |
| [`lab-win-run-key-write-any-process`](./rules/lab-win-run-key-write-any-process.yaml) | T1547.001 | Registry write | Exercise 03 wrote a Run value with PowerShell `New-ItemProperty`; the `reg.exe` rule could not see it |
| [`lab-win-run-key-via-powershell`](./rules/lab-win-run-key-via-powershell.yaml) | T1547.001 | PowerShell 4104 | Names the user and session for the same write, which the registry event cannot |
| [`lab-win-defender-platform-changed`](./rules/lab-win-defender-platform-changed.yaml) | T1685 | Process creation | A health check, not an attack alert. In exercise 04 the sensor stopped delivering Defender's event log when Defender updated itself, which blinded the event 5007 rule for 3.5 hours |

The three exclusion rules overlap on purpose. In exercise 02, an exclusion that existed for 318 ms produced no event 5007, so the first rule could not see it. The registry rule caught it.

The Run-key rules follow the same pattern: one rule on the registry effect, which any tool produces, and tool-specific rules on top that say who did it.

## Layout

```
rules/       one file per rule: metadata, the LimaCharlie rule as deployed, unit tests
sigma/       the same logic as portable Sigma rules
generated/   coverage table, ATT&CK Navigator layer, Splunk SPL and Elastic ES|QL (do not edit)
tools/       validate.py (the CI checks), dr_eval.py (offline rule evaluator), pinned requirements
```

Each rule file records its ATT&CK techniques, data sources, false positives, **known gaps**, and history (which exercise exposed the gap, how the rule was tested, how it performed). The `rule` block is the rule as deployed in LimaCharlie and can be copied into it unchanged.

## How rules are tested

**Before deployment, in LimaCharlie.**

1. **Unit tests** for every rule with `test_dr_rule_events`: real lab events fetched by atom ID, plus ordinary events as negatives.
2. **Replay** with `replay_dr_rule` over the exercise session that exposed the gap (for example, the exercise 01 session for the two process rules). Each had to match its one known event and nothing else. Replay skips oversized events such as large PowerShell script blocks, so its processed count is checked against an LCQL count of the same window.
3. **False-positive check** with LCQL for the PowerShell rule, which led to excluding Defender's own module code.

**On every change, in CI** ([workflow](../../../.github/workflows/detections.yml)), with no LimaCharlie credentials:

1. Schema checks: names, required fields, status, ATT&CK ID format.
2. ATT&CK checks against a pinned MITRE ATT&CK release (20.1, checksum verified). Each technique must exist and must not be revoked or deprecated.
3. Unit tests: the tests in each rule file run through [`dr_eval.py`](./tools/dr_eval.py), an offline evaluator for the D&R operators these rules use. Tests marked `known_gap` document evasions the rule is known to miss. They assert the miss, so a change that closes a gap shows up in review.
4. Sigma checks: each Sigma rule must parse, pass pySigma's validators, and carry the same ATT&CK techniques as its LimaCharlie rule.
5. Conversion: Sigma rules are converted to Splunk SPL and Elastic ES|QL. CI fails if the committed `generated/` files are out of date.

Test events are labelled by origin: **lab event** (taken from lab telemetry, trimmed to the fields the rule reads, identifiers removed), **reconstructed** (a lab event whose value was shortened in the investigation notes, completed by hand) or **synthetic** (written to test an edge case).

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

- `dr_eval.py` covers only the operators these rules use (`and`, `or`, `is`, `contains`, `starts with`, `ends with`, `matches`, `exists`, `is windows`, `not`, `case sensitive`). It refuses any other operator, so a rule cannot pass by accident. LimaCharlie's own rule test is the reference, and every rule passed it before deployment.
- The Sigma versions are translations, not exports. Field names follow Sigma's Windows taxonomy (`Image`, `CommandLine`, `TargetObject`, `ScriptBlockText`, `NewValue`), and their behaviour on another platform depends on that platform's log pipeline. In Elastic ES|QL, `like` is case-sensitive, unlike the LimaCharlie rules and Splunk.
- The LimaCharlie rule for registry writes sees Defender (`MsMpEng.exe`) as the writer. The Sigma version matches any writer.

## ATT&CK note

The exclusion rules were written on 2026-12-09 against T1562.001 (Impair Defenses: Disable or Modify Tools). When the rules moved into this repository, the ATT&CK check failed: T1562.001 has been revoked and replaced by **T1685 Disable or Modify Tools** under the new Defense Impairment tactic. The rules now use T1685 and keep the old ID under `attack_previous`. The lab's investigation reports keep the IDs they were written with.
