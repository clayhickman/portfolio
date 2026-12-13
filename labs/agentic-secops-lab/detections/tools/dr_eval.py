"""Offline evaluator for the subset of LimaCharlie D&R detection logic used in this repo.

This is a test harness, not a replacement for LimaCharlie. It lets the unit tests in
rules/*.yaml run in CI without a LimaCharlie key. Every rule here was also tested in
LimaCharlie itself (test_dr_rule_events and replay_dr_rule) before it was deployed.

Supported:
  detect.event / detect.events      match on routing/event_type
  op: and, or                       with nested `rules`
  op: is, contains, starts with, ends with, matches (re), exists
  op: is windows                    true when routing/plat is "windows"
  not: true                         inverts any operator
  case sensitive: false             case-insensitive string comparison (default: sensitive)

Paths are slash-separated, as in LimaCharlie (`event/EVENT/EventData/New Value`).
An operator on a path that is missing evaluates to false (before `not` is applied).
Any other operator raises UnsupportedOperator, so a rule cannot pass by accident.
"""

from __future__ import annotations

import re
from typing import Any

_MISSING = object()


class UnsupportedOperator(ValueError):
    pass


def get_path(event: dict, path: str) -> Any:
    node: Any = event
    for part in path.split("/"):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return _MISSING
    return node


def _norm(value: Any, case_sensitive: bool) -> str:
    text = str(value)
    return text if case_sensitive else text.lower()


def _eval_op(rule: dict, event: dict) -> bool:
    op = rule.get("op")
    if op in ("and", "or"):
        results = (evaluate_logic(r, event) for r in rule.get("rules", []))
        return all(results) if op == "and" else any(results)
    if op == "is windows":
        return get_path(event, "routing/plat") == "windows"

    actual = get_path(event, rule["path"])
    if op == "exists":
        return actual is not _MISSING
    if actual is _MISSING or actual is None:
        return False

    case_sensitive = rule.get("case sensitive", True)
    if op == "matches":
        return re.search(rule["re"], str(actual)) is not None

    have = _norm(actual, case_sensitive)
    want = _norm(rule["value"], case_sensitive)
    if op == "is":
        return have == want
    if op == "contains":
        return want in have
    if op == "starts with":
        return have.startswith(want)
    if op == "ends with":
        return have.endswith(want)
    raise UnsupportedOperator(f"operator not supported by the offline evaluator: {op!r}")


def evaluate_logic(rule: dict, event: dict) -> bool:
    result = _eval_op(rule, event)
    return not result if rule.get("not", False) else result


def matches(detect: dict, event: dict) -> bool:
    """Return True if the detect block of a D&R rule matches the event."""
    event_type = get_path(event, "routing/event_type")
    wanted = detect.get("events") or ([detect["event"]] if "event" in detect else [])
    if wanted and event_type not in wanted:
        return False
    return evaluate_logic(detect, event)
