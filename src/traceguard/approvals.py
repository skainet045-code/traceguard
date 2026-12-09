"""One-time, action-bound approval grants.

The HMAC key must be held by a trusted approval component, not by the agent.
The SQLite nonce store prevents replay within this store; it is not a distributed
consensus system and the database is not tamper-proof.
"""
import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Mapping

from .models import ActionRequest, Decision


class ApprovalError(PermissionError):
    """An approval grant is invalid, expired, mismatched, or already consumed."""


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ApprovalError("request arguments must be JSON-serializable") from exc


def _request_digest(request: ActionRequest) -> str:
    payload = {
        "action_id": request.action_id,
        "actor": request.actor,
        "tool": request.tool,
        "operation": request.operation,
        "resource": request.resource,
        "arguments": request.arguments,
    }
    return hashlib.sha256(_canonical(payload)).hexdigest()


class ApprovalAuthority:
    """Issue and atomically consume signed, single-use approvals.

    Construct this only in a trusted approval component. Do not expose issue()
    to the agent or model. Use the same protected key and nonce database for
    every process that must share replay protection.
    """

    def __init__(self, key: bytes, database: str | Path) -> None:
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("approval key must contain at least 32 bytes")
        self._key = key
        self.database = str(database)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS consumed_approvals (
                    nonce TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL,
                    consumed_at INTEGER NOT NULL
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30)
        db.execute("PRAGMA busy_timeout = 30000")
        return db

    def issue(
        self, request: ActionRequest, decision: Decision, *,
        expires_in_seconds: int = 300,
    ) -> str:
        """Create a grant after a trusted human/admin approval decision."""
        if decision.effect != "require_approval":
            raise ApprovalError("grants can only be issued for require_approval decisions")
        if not isinstance(expires_in_seconds, int) or not 1 <= expires_in_seconds <= 3600:
            raise ValueError("expires_in_seconds must be between 1 and 3600")
        now = int(time.time())
        payload = {
            "v": 1,
            "request_sha256": _request_digest(request),
            "matched_rules": list(decision.matched_rules),
            "policy_version": decision.policy_version,
            "issued_at": now,
            "expires_at": now + expires_in_seconds,
            "nonce": secrets.token_urlsafe(24),
        }
        body = _canonical(payload)
        signature = hmac.new(self._key, body, hashlib.sha256).digest()
        return (
            base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")
            + "." +
            base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
        )

    def consume(
        self, token: str, request: ActionRequest, decision: Decision,
    ) -> None:
        """Validate and atomically consume a grant; raises ApprovalError on failure."""
        if decision.effect != "require_approval":
            raise ApprovalError("current policy does not require approval")
        try:
            encoded_body, encoded_sig = token.split(".", 1)
            body = base64.urlsafe_b64decode(encoded_body + "=" * (-len(encoded_body) % 4))
            signature = base64.urlsafe_b64decode(encoded_sig + "=" * (-len(encoded_sig) % 4))
            expected = hmac.new(self._key, body, hashlib.sha256).digest()
            if not hmac.compare_digest(signature, expected):
                raise ApprovalError("invalid approval signature")
            payload = json.loads(body)
        except ApprovalError:
            raise
        except Exception as exc:
            raise ApprovalError("malformed approval token") from exc

        required = {
            "v", "request_sha256", "matched_rules", "policy_version",
            "issued_at", "expires_at", "nonce",
        }
        if not isinstance(payload, dict) or set(payload) != required or payload["v"] != 1:
            raise ApprovalError("unsupported approval token")
        now = int(time.time())
        if not isinstance(payload["expires_at"], int) or now >= payload["expires_at"]:
            raise ApprovalError("approval grant has expired")
        if payload["issued_at"] > now or payload["expires_at"] <= payload["issued_at"]:
            raise ApprovalError("invalid approval grant lifetime")
        if payload["request_sha256"] != _request_digest(request):
            raise ApprovalError("approval grant does not match this action")
        if payload["matched_rules"] != list(decision.matched_rules):
            raise ApprovalError("approval grant does not match current policy rules")
        if payload["policy_version"] != decision.policy_version:
            raise ApprovalError("approval grant does not match current policy version")
        nonce = payload["nonce"]
        if not isinstance(nonce, str) or not nonce:
            raise ApprovalError("invalid approval nonce")

        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "INSERT INTO consumed_approvals(nonce, expires_at, consumed_at) VALUES (?, ?, ?)",
                    (nonce, payload["expires_at"], now),
                )
        except sqlite3.IntegrityError as exc:
            raise ApprovalError("approval grant has already been consumed") from exc
