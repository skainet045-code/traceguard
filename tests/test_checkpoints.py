import json

import pytest

from traceguard.audit import SQLiteAuditLog
from traceguard.checkpoints import (
    create_checkpoint, generate_key_pair, verify_checkpoint,
)


def _append(log):
    class Request:
        action_id = "a1"
        actor = "agent"
        tool = "crm"
        operation = "read"
        resource = "account:1"
        arguments = {"id": 1}

    class Decision:
        effect = "allow"
        reason = "matched"
        policy_version = "v1"

    log.append(Request(), Decision())


def test_signed_checkpoint_verifies_and_detects_tampering(tmp_path):
    private, public = generate_key_pair()
    log = SQLiteAuditLog(tmp_path / "audit.db")
    _append(log)
    checkpoint = create_checkpoint(log, private)
    assert checkpoint["event_count"] == 1
    assert verify_checkpoint(checkpoint, public)
    changed = dict(checkpoint, chain_head="f" * 64)
    assert not verify_checkpoint(changed, public)
    _, other_public = generate_key_pair()
    assert not verify_checkpoint(checkpoint, other_public)


def test_checkpoint_refuses_invalid_audit_chain(tmp_path):
    private, _ = generate_key_pair()
    log = SQLiteAuditLog(tmp_path / "audit.db")
    _append(log)
    with log._connect() as db:
        db.execute("UPDATE audit_events SET reason = 'rewritten'")
    with pytest.raises(ValueError, match="invalid audit chain"):
        create_checkpoint(log, private)


def test_empty_chain_checkpoint_is_valid(tmp_path):
    private, public = generate_key_pair()
    checkpoint = create_checkpoint(SQLiteAuditLog(tmp_path / "empty.db"), private)
    assert checkpoint["event_count"] == 0
    assert verify_checkpoint(checkpoint, public)


def test_checkpoint_rejects_wrong_key_lengths(tmp_path):
    log = SQLiteAuditLog(tmp_path / "audit.db")
    with pytest.raises(ValueError, match="32 raw bytes"):
        create_checkpoint(log, b"short")
    _, public = generate_key_pair()
    assert not verify_checkpoint({}, public)
    with pytest.raises(ValueError, match="32 raw bytes"):
        verify_checkpoint({}, b"short")


def test_checkpoint_matches_database_prefix_and_allows_later_appends(tmp_path):
    private, public = generate_key_pair()
    log = SQLiteAuditLog(tmp_path / "audit.db")
    _append(log)
    checkpoint = create_checkpoint(log, private)
    _append(log)
    from traceguard.checkpoints import verify_checkpoint_against_log
    assert verify_checkpoint_against_log(checkpoint, public, log)


def test_checkpoint_detects_rewritten_but_rehashed_history(tmp_path):
    import hashlib
    from traceguard.audit import _EVENT_COLUMNS, _canonical
    from traceguard.checkpoints import verify_checkpoint_against_log

    private, public = generate_key_pair()
    log = SQLiteAuditLog(tmp_path / "audit.db")
    _append(log)
    checkpoint = create_checkpoint(log, private)

    # Simulate an attacker rewriting one event and recomputing a locally valid chain.
    with log._connect() as db:
        row = db.execute(
            "SELECT " + ", ".join(_EVENT_COLUMNS) + " FROM audit_events ORDER BY seq"
        ).fetchone()
        values = dict(zip(_EVENT_COLUMNS, row))
        values["reason"] = "rewritten"
        payload = {key: values[key] for key in _EVENT_COLUMNS[:-1]}
        values["event_hash"] = hashlib.sha256(
            _canonical(payload).encode("utf-8")
        ).hexdigest()
        db.execute(
            "UPDATE audit_events SET reason = ?, event_hash = ? WHERE event_id = ?",
            (values["reason"], values["event_hash"], values["event_id"]),
        )

    assert log.verify()  # The attacker rebuilt a self-consistent local chain.
    assert not verify_checkpoint_against_log(checkpoint, public, log)
