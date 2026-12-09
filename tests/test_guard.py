import pytest

from traceguard import (
    ActionRequest, ApprovalRequired, Guard, PolicyDenied, PolicyEngine,
    PolicyRule, SQLiteAuditLog, load_policy,
)


def make_request(**kwargs):
    values = dict(
        actor="agent", tool="github", operation="read",
        resource="repo:acme/docs", arguments={"branch": "main"},
    )
    values.update(kwargs)
    return ActionRequest(**values)


def make_guard(tmp_path, rules):
    return Guard(PolicyEngine(rules), SQLiteAuditLog(tmp_path / "audit.db"))


def test_explicit_allow_executes(tmp_path):
    guard = make_guard(tmp_path, [PolicyRule("allow", tool="github", operation="read")])
    called = []
    result = guard.execute(make_request(), lambda: called.append(True) or "ok")
    assert result == "ok"
    assert called == [True]


def test_default_deny_never_executes(tmp_path):
    guard = make_guard(tmp_path, [])
    called = []
    with pytest.raises(PolicyDenied):
        guard.execute(make_request(), lambda: called.append(True))
    assert called == []


def test_deny_overrides_allow(tmp_path):
    guard = make_guard(tmp_path, [
        PolicyRule("allow", tool="github", operation="*"),
        PolicyRule("deny", tool="github", operation="delete"),
    ])
    with pytest.raises(PolicyDenied):
        guard.execute(make_request(operation="delete"), lambda: pytest.fail("must not run"))


def test_approval_never_executes(tmp_path):
    guard = make_guard(tmp_path, [PolicyRule("require_approval", tool="github")])
    with pytest.raises(ApprovalRequired):
        guard.execute(make_request(), lambda: pytest.fail("must not run"))


def test_audit_chain_verifies_and_detects_edit(tmp_path):
    path = tmp_path / "audit.db"
    audit = SQLiteAuditLog(path)
    guard = Guard(PolicyEngine([PolicyRule("allow", tool="github")]), audit)
    guard.check(make_request())
    assert audit.verify()

    import sqlite3
    with sqlite3.connect(path) as db:
        db.execute("UPDATE audit_events SET reason = 'edited' WHERE seq = 1")
    assert not audit.verify()


def test_request_requires_identity_fields():
    with pytest.raises(ValueError):
        make_request(actor=" ")


def test_unnamed_rules_receive_distinct_stable_ids():
    policy = PolicyEngine([
        PolicyRule("allow", tool="github"),
        PolicyRule("deny", tool="github", operation="delete"),
    ])
    decision = policy.evaluate(make_request(operation="delete"))
    assert decision.matched_rules == ("rule-1", "rule-2")


def test_duplicate_explicit_rule_ids_are_rejected():
    with pytest.raises(ValueError, match="explicit rule_id"):
        PolicyEngine([
            PolicyRule("allow", rule_id="same"),
            PolicyRule("deny", rule_id="same"),
        ])


def test_load_policy_json(tmp_path):
    import json

    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps({
        "version": "test-v2",
        "rules": [
            {"effect": "allow", "tool": "github", "operation": "read"}
        ],
    }), encoding="utf-8")
    policy = load_policy(policy_file)
    assert policy.version == "test-v2"
    assert policy.evaluate(make_request()).effect == "allow"


def test_load_policy_rejects_unknown_fields(tmp_path):
    import json

    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps({
        "rules": [{"effect": "allow", "tool": "github", "allow_everything": True}]
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown fields"):
        load_policy(policy_file)


@pytest.mark.parametrize("source", [
    '{"rules": [], "rules": [{"effect": "allow"}]}',
    '{"rules": [{"effect": "deny", "effect": "allow"}]}',
])
def test_load_policy_rejects_duplicate_json_keys(tmp_path, source):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(source, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_policy(policy_file)


def test_policy_rule_rejects_non_string_effect():
    with pytest.raises(ValueError, match="effect"):
        PolicyRule(effect=[])
