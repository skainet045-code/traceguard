"""Run deterministic JSON policy regression cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import ActionRequest
from .policy import PolicyEngine

_ALLOWED_TOP = {"cases"}
_ALLOWED_CASE = {"name", "request", "expect", "matched_rules"}
_ALLOWED_REQUEST = {"actor", "tool", "operation", "resource", "arguments", "action_id"}
_EXPECTED_EFFECTS = {"allow", "deny", "require_approval"}


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def run_policy_tests(policy: PolicyEngine, cases_path: str | Path) -> tuple[int, int, list[str]]:
    """Run a strict JSON test suite; return (passed, total, failures)."""
    try:
        document: Any = json.loads(
            Path(cases_path).read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"cannot read policy test file: {exc}") from exc

    if not isinstance(document, dict):
        raise ValueError("policy test document must be a JSON object")
    unknown = set(document) - _ALLOWED_TOP
    if unknown:
        raise ValueError(f"unknown policy test fields: {sorted(unknown)}")
    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("policy test document must contain a non-empty cases array")

    failures: list[str] = []
    passed = 0
    for index, case in enumerate(cases):
        label = f"case {index + 1}"
        if not isinstance(case, dict):
            raise ValueError(f"{label} must be a JSON object")
        unknown_case = set(case) - _ALLOWED_CASE
        if unknown_case:
            raise ValueError(f"{label} has unknown fields: {sorted(unknown_case)}")
        name = case.get("name", label)
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{label} name must be a non-empty string")
        request_data = case.get("request")
        if not isinstance(request_data, dict):
            raise ValueError(f"{name}: request must be a JSON object")
        unknown_request = set(request_data) - _ALLOWED_REQUEST
        if unknown_request:
            raise ValueError(f"{name}: unknown request fields: {sorted(unknown_request)}")
        if not {"actor", "tool", "operation", "resource"} <= set(request_data):
            raise ValueError(f"{name}: request requires actor, tool, operation, and resource")
        expected = case.get("expect")
        if not isinstance(expected, str) or expected not in _EXPECTED_EFFECTS:
            raise ValueError(f"{name}: expect must be one of {sorted(_EXPECTED_EFFECTS)}")
        expected_rules = case.get("matched_rules")
        if expected_rules is not None and (
            not isinstance(expected_rules, list)
            or any(not isinstance(rule, str) for rule in expected_rules)
        ):
            raise ValueError(f"{name}: matched_rules must be an array of strings")

        request = ActionRequest(**request_data)
        decision = policy.evaluate(request)
        mismatches = []
        if decision.effect != expected:
            mismatches.append(f"expected {expected}, got {decision.effect}")
        if expected_rules is not None and list(decision.matched_rules) != expected_rules:
            mismatches.append(
                f"expected matched_rules {expected_rules}, got {list(decision.matched_rules)}"
            )
        if mismatches:
            failures.append(f"{name}: " + "; ".join(mismatches))
        else:
            passed += 1

    return passed, len(cases), failures
