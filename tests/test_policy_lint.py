import pytest

from traceguard import PolicyEngine, PolicyRule
from traceguard.policy_lint import lint_policy


def test_lint_flags_unrestricted_allow_as_error():
    policy = PolicyEngine([PolicyRule("allow")])
    findings = lint_policy(policy)
    assert len(findings) == 1
    assert findings[0].code == "unrestricted-allow"
    assert findings[0].severity == "error"
    assert findings[0].rule_id == "rule-1"


def test_lint_flags_partial_wildcards_as_warning():
    policy = PolicyEngine([
        PolicyRule("allow", actor="support-*", tool="crm", operation="send",
                   resource="contact:*", rule_id="support-send")
    ])
    findings = lint_policy(policy)
    assert len(findings) == 1
    assert findings[0].code == "broad-allow"
    assert findings[0].severity == "warning"
    assert "actor, resource" in findings[0].message


def test_lint_ignores_exactly_scoped_allows_and_broad_denies():
    policy = PolicyEngine([
        PolicyRule("allow", actor="agent-1", tool="crm", operation="read",
                   resource="account:42"),
        PolicyRule("deny"),
        PolicyRule("require_approval"),
    ])
    assert lint_policy(policy) == ()


def test_lint_does_not_change_policy_decisions():
    policy = PolicyEngine([PolicyRule("allow", tool="crm")])
    before = policy.evaluate(__import__("traceguard").ActionRequest(
        actor="agent", tool="crm", operation="read", resource="account:42"
    ))
    lint_policy(policy)
    after = policy.evaluate(__import__("traceguard").ActionRequest(
        actor="agent", tool="crm", operation="read", resource="account:42"
    ))
    assert before == after
