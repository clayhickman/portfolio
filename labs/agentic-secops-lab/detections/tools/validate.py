#!/usr/bin/env python3
"""Validate, test and document the lab's detection rules.

For every rules/<name>.yaml this script:
  1. checks the metadata schema (name matches the file, ATT&CK IDs well formed, required fields);
  2. runs the rule's unit tests through the offline D&R evaluator (tools/dr_eval.py);
  3. loads the matching Sigma rule with pySigma, runs pySigma's rule validators against it, and checks
     it carries the same ATT&CK techniques;
  4. checks each ATT&CK technique exists and is not revoked or deprecated;
  5. writes generated/: a coverage table, an ATT&CK Navigator layer, and the Sigma rules converted
     to Splunk SPL and Elastic ES|QL.

With --check, step 5 compares instead of writing and fails if generated/ is out of date.
Exit code 0 means every check passed.

Usage:
  python tools/validate.py --attack-data enterprise-attack-20.1.json [--check]

The ATT&CK bundle is pinned (20.1) so generated/ only changes when the rules do. Download it from
https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml
from sigma.backends.elasticsearch import ESQLBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.pipelines.elasticsearch import pipelines as elastic_pipelines
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.validation import SigmaValidator
from sigma.validators.core import validators as sigma_validators

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dr_eval import UnsupportedOperator, matches  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
GENERATED = ROOT / "generated"

ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
REQUIRED = ["name", "title", "status", "attack", "data_sources", "description",
            "false_positives", "known_gaps", "history", "sigma", "rule", "tests"]
SIGMA_VALIDATOR: SigmaValidator
STATUSES = {"deployed", "testing", "draft", "retired"}


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.lines: list[str] = []

    def fail(self, where: str, msg: str) -> None:
        self.errors.append(f"{where}: {msg}")
        self.lines.append(f"  FAIL  {msg}")

    def ok(self, msg: str) -> None:
        self.lines.append(f"  ok    {msg}")


def load_attack(path: Path) -> dict[str, dict]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    techniques: dict[str, dict] = {}
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern":
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                techniques[ref["external_id"]] = {
                    "name": obj["name"],
                    "usable": not obj.get("revoked") and not obj.get("x_mitre_deprecated"),
                    "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
                }
    return techniques


def check_rule(path: Path, doc: dict, attack: dict, rep: Report) -> str | None:
    """Check one rule file. Returns the Sigma rule's text if it is usable, else None."""
    where = path.name
    for key in REQUIRED:
        if key not in doc:
            rep.fail(where, f"missing field `{key}`")
    if rep.errors and any(e.startswith(where) for e in rep.errors):
        return None

    if doc["name"] != path.stem:
        rep.fail(where, f"name `{doc['name']}` does not match file name")
    if not doc["name"].startswith("lab-"):
        rep.fail(where, "rule names must start with `lab-`")
    if doc["status"] not in STATUSES:
        rep.fail(where, f"status `{doc['status']}` not in {sorted(STATUSES)}")
    for tid in doc["attack"]:
        if not ATTACK_ID.match(tid):
            rep.fail(where, f"malformed ATT&CK ID `{tid}`")
        else:
            if tid not in attack:
                rep.fail(where, f"ATT&CK ID `{tid}` not found in ATT&CK data")
            elif not attack[tid]["usable"]:
                rep.fail(where, f"ATT&CK ID `{tid}` is revoked or deprecated")
            else:
                rep.ok(f"ATT&CK {tid} {attack[tid]['name']}")

    rule = doc["rule"]
    if "detect" not in rule or "respond" not in rule:
        rep.fail(where, "rule needs `detect` and `respond`")
        return None
    if not any(a.get("action") == "report" for a in rule["respond"]):
        rep.fail(where, "respond has no `report` action")

    # Unit tests
    expects = {t.get("expect") for t in doc["tests"] if not t.get("known_gap")}
    if not {"match", "no_match"} <= expects:
        rep.fail(where, "needs at least one `match` and one `no_match` test")
    for test in doc["tests"]:
        try:
            got = "match" if matches(rule["detect"], test["event"]) else "no_match"
        except UnsupportedOperator as exc:
            rep.fail(where, str(exc))
            continue
        label = f"[{test['expect']}] {test['name']}" + (" (known gap)" if test.get("known_gap") else "")
        if got == test["expect"]:
            rep.ok(label)
        else:
            rep.fail(where, f"{label}: got {got}")

    # Sigma counterpart
    sigma_path = (path.parent / doc["sigma"]).resolve()
    if not sigma_path.exists():
        rep.fail(where, f"Sigma file not found: {doc['sigma']}")
        return None
    collection = SigmaCollection.from_yaml(sigma_path.read_text(encoding="utf-8"))
    if collection.errors:
        for err in collection.errors:
            rep.fail(where, f"Sigma: {err}")
        return None
    sigma_rule = collection.rules[0]
    issues = SIGMA_VALIDATOR.validate_rules(collection)
    for issue in issues:
        rep.fail(where, f"Sigma validator: {issue}")
    tags = {f"{t.namespace}.{t.name}".lower() for t in sigma_rule.tags}
    want = {f"attack.{tid.lower()}" for tid in doc["attack"]}
    if not want <= tags:
        rep.fail(where, f"Sigma tags missing {sorted(want - tags)}")
    else:
        rep.ok(f"Sigma {sigma_path.name} parses, passes pySigma validators, carries {', '.join(sorted(want))}")
    return sigma_path.read_text(encoding="utf-8")


def convert(sigma_text: str) -> dict[str, str]:
    # Each backend gets its own freshly parsed copy: a processing pipeline changes the rule
    # objects in place, so reusing one collection would leak Splunk field names into ES|QL.
    backends = {
        "splunk": SplunkBackend(splunk_windows_pipeline()),
        "esql": ESQLBackend(elastic_pipelines["ecs_windows"]()),
    }
    return {name: "\n".join(backend.convert(SigmaCollection.from_yaml(sigma_text)))
            for name, backend in backends.items()}


def build_outputs(docs: list[dict], conversions: dict[str, dict[str, str]],
                  attack: dict) -> dict[str, str]:
    out: dict[str, str] = {}

    rows = ["| Technique | Rule | Data source | Status | Tests (match / no match / known gaps) |",
            "| --- | --- | --- | --- | --- |"]
    for d in sorted(docs, key=lambda d: (d["attack"][0], d["name"])):
        n_match = sum(1 for t in d["tests"] if t["expect"] == "match" and not t.get("known_gap"))
        n_no = sum(1 for t in d["tests"] if t["expect"] == "no_match" and not t.get("known_gap"))
        n_gap = sum(1 for t in d["tests"] if t.get("known_gap"))
        techs = ", ".join(
            f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)"
            + (f" {attack[t]['name']}" if t in attack else "")
            for t in d["attack"])
        rows.append(f"| {techs} | [`{d['name']}`](../rules/{d['name']}.yaml) | "
                    f"{', '.join(d['data_sources'])} | {d['status']} | {n_match} / {n_no} / {n_gap} |")
    out["coverage.md"] = (
        "# Detection coverage\n\n"
        "Generated by `tools/validate.py` from `rules/`. Do not edit by hand.\n\n"
        + "\n".join(rows) + "\n")

    scores: dict[str, int] = {}
    for d in docs:
        for t in d["attack"]:
            scores[t] = scores.get(t, 0) + 1
    layer = {
        "name": "Agentic SecOps Lab detections",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Techniques covered by the lab's custom LimaCharlie rules; score = number of rules.",
        "gradient": {"colors": ["#c6dbef", "#08519c"], "minValue": 0, "maxValue": max(scores.values())},
        "techniques": [
            {"techniqueID": t, "score": s, "enabled": True,
             "comment": "; ".join(d["name"] for d in docs if t in d["attack"])}
            for t, s in sorted(scores.items())
        ],
    }
    out["attack-navigator-layer.json"] = json.dumps(layer, indent=2) + "\n"

    for target, ext in (("splunk", "spl"), ("esql", "esql")):
        body = [f"// Generated by tools/validate.py from sigma/ with pySigma ({target}). Do not edit by hand."]
        for name in sorted(conversions):
            body.append(f"\n// {name}\n{conversions[name][target]}")
        out[f"queries.{ext}"] = "\n".join(body) + "\n"
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--attack-data", type=Path, required=True, help="MITRE ATT&CK enterprise STIX bundle (JSON)")
    ap.add_argument("--check", action="store_true", help="fail if generated/ is out of date instead of writing it")
    args = ap.parse_args()

    attack = load_attack(args.attack_data)
    # Point pySigma's ATT&CK tag validator at the same pinned bundle (no network lookup).
    mitre_attack.set_url(str(args.attack_data.resolve()))
    global SIGMA_VALIDATOR
    # D3FEND tags are not used here, and that validator downloads its data at run time.
    SIGMA_VALIDATOR = SigmaValidator([v for k, v in sigma_validators.items() if k != "d3_fendtag"])
    rep = Report()
    docs: list[dict] = []
    conversions: dict[str, dict[str, str]] = {}

    files = sorted(RULES.glob("*.yaml"))
    if not files:
        print("no rules found", file=sys.stderr)
        return 1
    for path in files:
        rep.lines.append(path.name)
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        sigma_text = check_rule(path, doc, attack, rep)
        docs.append(doc)
        if sigma_text is not None:
            conversions[doc["name"]] = convert(sigma_text)

    if not rep.errors:
        outputs = build_outputs(docs, conversions, attack)
        if args.check:
            stale = [n for n, c in outputs.items()
                     if not (GENERATED / n).exists() or (GENERATED / n).read_text(encoding="utf-8") != c]
            for n in stale:
                rep.fail("generated", f"{n} is out of date; run tools/validate.py and commit generated/")
        else:
            GENERATED.mkdir(exist_ok=True)
            for n, c in outputs.items():
                (GENERATED / n).write_text(c, encoding="utf-8")
            rep.lines.append(f"wrote {len(outputs)} files to generated/")

    print("\n".join(rep.lines))
    n_tests = sum(len(d.get("tests", [])) for d in docs)
    if rep.errors:
        print(f"\n{len(rep.errors)} check(s) failed:", *rep.errors, sep="\n  ")
        return 1
    print(f"\nAll checks passed: {len(docs)} rules, {n_tests} unit tests"
          + f", ATT&CK checked against {args.attack_data.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
