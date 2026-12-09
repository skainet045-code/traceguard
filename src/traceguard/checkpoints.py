"""Ed25519 checkpoints for independently anchoring the local audit chain."""

import base64
import json
from datetime import datetime, timezone
from typing import Any, Mapping

from .audit import SQLiteAuditLog, _EVENT_COLUMNS, _GENESIS


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:
        raise RuntimeError(
            "Ed25519 support requires: pip install traceguard[signing]"
        ) from exc
    return Ed25519PrivateKey, Ed25519PublicKey, serialization


def generate_key_pair() -> tuple[bytes, bytes]:
    """Return raw 32-byte private and public Ed25519 keys."""
    PrivateKey, _, serialization = _ed25519()
    private = PrivateKey.generate()
    return (
        private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ),
    )


def create_checkpoint(audit_log: SQLiteAuditLog, private_key: bytes) -> dict[str, Any]:
    """Sign the verified current chain head. Keep the private key off-host if possible."""
    PrivateKey, _, _ = _ed25519()
    if len(private_key) != 32:
        raise ValueError("Ed25519 private key must be exactly 32 raw bytes")
    rows = audit_log._read_rows()
    if not audit_log._verify_rows(rows):
        raise ValueError("refusing to checkpoint an invalid audit chain")
    last = dict(zip(_EVENT_COLUMNS, rows[-1])) if rows else {}
    body = {
        "format": "traceguard-audit-checkpoint-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "event_count": len(rows),
        "chain_head": last.get("event_hash", _GENESIS),
        "last_event_timestamp": last.get("timestamp"),
        "last_policy_version": last.get("policy_version"),
    }
    signature = PrivateKey.from_private_bytes(private_key).sign(_canonical(body))
    return {
        **body,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_checkpoint(checkpoint: Mapping[str, Any], public_key: bytes) -> bool:
    """Verify a checkpoint using only the trusted raw 32-byte public key."""
    _, PublicKey, _ = _ed25519()
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 raw bytes")
    expected = {
        "format", "created_at", "event_count", "chain_head",
        "last_event_timestamp", "last_policy_version", "signature",
    }
    if not isinstance(checkpoint, Mapping) or set(checkpoint) != expected:
        return False
    if checkpoint.get("format") != "traceguard-audit-checkpoint-v1":
        return False
    if type(checkpoint.get("event_count")) is not int or checkpoint["event_count"] < 0:
        return False
    head = checkpoint.get("chain_head")
    if not isinstance(head, str) or len(head) != 64:
        return False
    try:
        signature = base64.b64decode(checkpoint["signature"], validate=True)
        body = {key: checkpoint[key] for key in expected if key != "signature"}
        PublicKey.from_public_bytes(public_key).verify(signature, _canonical(body))
        return True
    except Exception:
        # InvalidSignature and malformed base64 are both verification failures.
        return False


def verify_checkpoint_against_log(
    checkpoint: Mapping[str, Any],
    public_key: bytes,
    audit_log: SQLiteAuditLog,
) -> bool:
    """Verify signature and prove the current valid log contains the signed prefix."""
    if not verify_checkpoint(checkpoint, public_key):
        return False
    rows = audit_log._read_rows()
    if not audit_log._verify_rows(rows):
        return False
    count = checkpoint["event_count"]
    if count > len(rows):
        return False
    if count == 0:
        expected_head = _GENESIS
    else:
        expected_head = dict(zip(_EVENT_COLUMNS, rows[count - 1]))["event_hash"]
    return expected_head == checkpoint["chain_head"]
