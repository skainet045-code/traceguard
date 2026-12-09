# One-time approval grants

TraceGuard supports signed, short-lived approvals for requests whose current policy
effect is `require_approval`.

## Flow

1. The policy engine evaluates the exact action request.
2. A trusted human-facing approval component reviews the request and, only after
   an actual approval decision, calls `ApprovalAuthority.issue(request, decision)`.
3. The resulting opaque token is passed to `Guard.execute(..., approval_token=token)`.
4. TraceGuard re-evaluates the current policy, checks the HMAC signature, expiry,
   action digest, matched rule IDs and policy version, then atomically records the
   nonce as consumed before invoking the operation.

The token is bound to actor, tool, operation, resource, arguments and action ID.
Changing any of these invalidates the grant. A token can be consumed only once
against the same SQLite nonce database.

## Minimal example

```python
from traceguard import (
    ActionRequest, ApprovalAuthority, Guard, PolicyEngine,
    PolicyRule, SQLiteAuditLog,
)

# Load this key from a secret manager or protected local secret file.
# Never commit it, expose it to the agent/model, or hard-code it in a repo.
approval_key = load_secret_bytes()
authority = ApprovalAuthority(approval_key, "approval-state.db")

policy = PolicyEngine([
    PolicyRule("require_approval", tool="github", operation="delete"),
])
guard = Guard(policy, SQLiteAuditLog("traceguard.db"), authority)
request = ActionRequest(
    actor="trusted-agent-identity",
    tool="github",
    operation="delete",
    resource="repo:acme/docs",
    arguments={"branch": "old-preview"},
)

pending = policy.evaluate(request)
# This call belongs ONLY in a trusted approval component, after a human/admin
# has approved the displayed action. Do not expose it as an agent tool.
grant = authority.issue(request, pending, expires_in_seconds=180)

# The agent may present the grant, but cannot mint or modify one.
guard.execute(request, lambda: github_delete_branch(), approval_token=grant)
```

The example's `load_secret_bytes()` is intentionally application-provided:
TraceGuard does not generate, persist, or ship a default approval secret.

## Security boundaries and limitations

- **Trusted issuer:** possession of the HMAC key grants the ability to mint
  approvals. Keep `issue()` and the key outside model/agent control. The library
  cannot prove that a human actually approved; the integrating application must
  enforce that workflow.
- **Replay scope:** the SQLite unique nonce constraint prevents replay among
  processes sharing that database. Separate databases do not share replay state.
  This is not a distributed coordination protocol.
- **Storage integrity:** the nonce database is local state, not tamper-proof.
  An attacker able to rewrite it may defeat local replay tracking. Protect it
  with OS permissions, backups and appropriate host isolation.
- **Key management:** use a high-entropy secret of at least 32 bytes. Rotation
  invalidates outstanding grants unless the application deliberately retains
  a verifier for the prior key. The current API uses one active key and has no
  key-ID/key-ring rotation mechanism.
- **Policy changes:** grants are rejected if matched rules or policy version
  differ at execution time.
- **Execution boundary:** this protects calls routed through `Guard.execute`.
  It does not prevent direct calls that bypass TraceGuard, and does not replace
  IAM, application authorization, sandboxing, OS isolation or network controls.
- **Audit:** audit records store argument digests, not raw arguments. The local
  SQLite hash chain is tamper-evident, not tamper-proof.

This feature is a security building block, not a production security certification.
Review the integration and threat model before using it to protect real systems.
