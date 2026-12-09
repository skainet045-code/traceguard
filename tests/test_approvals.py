import pytest

from traceguard import ActionRequest, Decision
from traceguard.approvals import ApprovalAuthority, ApprovalError


def request(**changes):
    values = dict(
        actor="agent-a", tool="github", operation="delete",
        resource="repo:acme/private", arguments={"branch": "main"},
        action_id="action-123",
    )
    values.update(changes)
    return ActionRequest(**values)


def decision():
    return Decision("require_approval", "sensitive operation", ("rule-4",), "policy-2")


def authority(tmp_path):
    return ApprovalAuthority(b"k" * 32, tmp_path / "approvals.db")


def test_grant_is_action_bound_and_single_use(tmp_path):
    auth = authority(tmp_path)
    req = request()
    token = auth.issue(req, decision())
    auth.consume(token, req, decision())
    with pytest.raises(ApprovalError, match="already been consumed"):
        auth.consume(token, req, decision())


@pytest.mark.parametrize("change", [
    {"actor": "agent-b"},
    {"tool": "shell"},
    {"operation": "read"},
    {"resource": "repo:other/private"},
    {"arguments": {"branch": "release"}},
    {"action_id": "different-action"},
])
def test_grant_cannot_be_reused_for_changed_action(tmp_path, change):
    auth = authority(tmp_path)
    token = auth.issue(request(), decision())
    with pytest.raises(ApprovalError, match="does not match"):
        auth.consume(token, request(**change), decision())


def test_grant_rejects_changed_policy(tmp_path):
    auth = authority(tmp_path)
    token = auth.issue(request(), decision())
    changed = Decision("require_approval", "new policy", ("rule-5",), "policy-3")
    with pytest.raises(ApprovalError, match="current policy"):
        auth.consume(token, request(), changed)


def test_grant_rejects_tampering(tmp_path):
    auth = authority(tmp_path)
    token = auth.issue(request(), decision())
    body, signature = token.split(".")
    tampered = body[:-1] + ("A" if body[-1] != "A" else "B")
    with pytest.raises(ApprovalError):
        auth.consume(tampered + "." + signature, request(), decision())


def test_issue_requires_approval_decision_and_bounded_ttl(tmp_path):
    auth = authority(tmp_path)
    with pytest.raises(ApprovalError):
        auth.issue(request(), Decision("allow", "allowed"))
    with pytest.raises(ValueError):
        auth.issue(request(), decision(), expires_in_seconds=3601)


def test_short_key_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        ApprovalAuthority(b"short", tmp_path / "approvals.db")


def test_guard_executes_only_after_valid_approval(tmp_path):
    from traceguard import Guard, PolicyEngine, PolicyRule, SQLiteAuditLog

    req = request()
    policy = PolicyEngine([
        PolicyRule("require_approval", tool="github", operation="delete")
    ])
    authority = authority_for_guard = ApprovalAuthority(
        b"z" * 32, tmp_path / "approval-state.db"
    )
    guard = Guard(policy, SQLiteAuditLog(tmp_path / "audit.db"), authority)
    pending = policy.evaluate(req)
    token = authority_for_guard.issue(req, pending)
    called = []
    assert guard.execute(
        req, lambda: called.append("ran") or "ok", approval_token=token
    ) == "ok"
    assert called == ["ran"]
    with pytest.raises(ApprovalError):
        guard.execute(req, lambda: pytest.fail("replay must not run"), approval_token=token)


def test_guard_without_authority_still_fails_closed(tmp_path):
    from traceguard import ApprovalRequired, Guard, PolicyEngine, PolicyRule, SQLiteAuditLog

    guard = Guard(
        PolicyEngine([PolicyRule("require_approval", tool="github")]),
        SQLiteAuditLog(tmp_path / "audit.db"),
    )
    with pytest.raises(ApprovalRequired):
        guard.execute(request(), lambda: pytest.fail("must not run"))



def test_grant_expiry_is_enforced(tmp_path, monkeypatch):
    import traceguard.approvals as approvals

    now = [1_800_000_000]
    monkeypatch.setattr(approvals.time, "time", lambda: now[0])
    auth = authority(tmp_path)
    req = request()
    token = auth.issue(req, decision(), expires_in_seconds=5)
    now[0] += 5
    with pytest.raises(ApprovalError, match="expired"):
        auth.consume(token, req, decision())


def test_signed_token_with_duplicate_json_keys_is_rejected(tmp_path):
    import base64
    import hashlib
    import hmac

    auth = authority(tmp_path)
    body = (
        b'{"v":1,"v":1,"request_sha256":"unused","matched_rules":[],'
        b'"policy_version":"policy-2","issued_at":1800000000,'
        b'"expires_at":1800000300,"nonce":"duplicate-key-test"}'
    )
    signature = hmac.new(b"k" * 32, body, hashlib.sha256).digest()
    token = (
        base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")
        + "."
        + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    )
    with pytest.raises(ApprovalError, match="malformed"):
        auth.consume(token, request(), decision())
