"""Safe local demo of TraceGuard's approval flow.

This demo deletes only an in-memory fake resource. It never calls GitHub or a
real external tool. The ephemeral signing key and SQLite state are discarded
when the process exits; this is intentionally not a deployment recipe.
"""
import argparse
import secrets
import tempfile
from pathlib import Path

from traceguard import (
    ActionRequest, ApprovalAuthority, ApprovalRequired, Guard,
    PolicyEngine, PolicyRule, SQLiteAuditLog,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--approve", action="store_true",
        help="simulate an explicit operator approval in this local demo",
    )
    args = parser.parse_args()

    fake_resources = {"repo:demo/docs": {"branch": "old-preview"}}
    request = ActionRequest(
        actor="demo-agent",
        tool="demo-repository",
        operation="delete",
        resource="repo:demo/docs",
        arguments={"branch": "old-preview"},
        action_id="demo-delete-old-preview",
    )
    policy = PolicyEngine(
        [PolicyRule(
            "require_approval", tool="demo-repository", operation="delete",
            resource="repo:demo/*", actor="demo-agent",
        )],
        version="demo-policy-v1",
    )

    with tempfile.TemporaryDirectory(prefix="traceguard-demo-") as temp:
        state = Path(temp)
        authority = ApprovalAuthority(
            secrets.token_bytes(32), state / "approval-state.sqlite",
        )
        guard = Guard(
            policy, SQLiteAuditLog(state / "audit.sqlite"), authority,
        )

        def fake_delete():
            return fake_resources.pop(request.resource, None)

        if not args.approve:
            try:
                guard.execute(request, fake_delete)
            except ApprovalRequired as exc:
                print(f"BLOCKED pending operator approval: {exc}")
                print("Nothing was deleted. Re-run with --approve to simulate approval.")
                return 0
            raise RuntimeError("policy unexpectedly allowed the delete")

        pending = policy.evaluate(request)
        print("REQUEST: delete branch old-preview from fake repo:demo/docs")
        print("OPERATOR: explicit --approve flag supplied")
        token = authority.issue(request, pending, expires_in_seconds=120)
        result = guard.execute(request, fake_delete, approval_token=token)
        print(f"EXECUTED against fake in-memory backend: {result!r}")

        try:
            guard.execute(request, fake_delete, approval_token=token)
        except PermissionError as exc:
            print(f"REPLAY BLOCKED: {exc}")
        else:
            raise RuntimeError("approval replay unexpectedly succeeded")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
