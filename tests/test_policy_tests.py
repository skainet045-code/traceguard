import json

import pytest

from traceguard import PolicyEngine, PolicyRule
from traceguard.policy_tests import run_policy_tests


def test_policy_test_suite_passes(tmp_path):
    cases = {
        "cases": [
            {
                "name": "read is allowed",
                "request": {
                    "actor": "agent",
                    "tool": "github",
                    "operation": "read",
                    "resource": "repo:acme/docs",
                },
                "expect": "allow",
                "matched_rules": ["rule-1"],
            },
            {
                "name": "unmatched action is denied",
                "request": {
                    "actor": "agent",
                    "tool": "shell",
                    "operation": "execute",
                    "resource": "host:local",
                },
                "expect": "deny",
                "matched_rules": [],
            },
        ]
    }
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(cases), encoding="utf-8")
    passed, total, failures = run_policy_tests(
        PolicyEngine([PolicyRule("allow", tool="github", operation="read")]),
        path,
    )
    assert (passed, total, failures) == (2, 2, [])


def test_policy_test_suite_reports_expectation_mismatch(tmp_path):
    path = tmp_path / "cases.json"
    path.write_text(json.dumps({
        "cases": [{
            "name": "wrong expectation",
            "request": {
                "actor": "agent", "tool": "shell",
                "operation": "execute", "resource": "host:local",
            },
            "expect": "allow",
        }]
    }), encoding="utf-8")
    passed, total, failures = run_policy_tests(PolicyEngine([]), path)
    assert (passed, total) == (0, 1)
    assert "expected allow, got deny" in failures[0]


def test_policy_test_suite_rejects_unknown_fields(tmp_path):
    path = tmp_path / "cases.json"
    path.write_text(json.dumps({"cases": [], "ignore_errors": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown policy test fields"):
        run_policy_tests(PolicyEngine([]), path)


def test_policy_test_suite_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "cases.json"
    path.write_text('{"cases": [], "cases": [{"expect": "allow"}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        run_policy_tests(PolicyEngine([]), path)
