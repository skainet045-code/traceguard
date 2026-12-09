# Architecture and threat model

## Product boundary

TraceGuard is a policy enforcement point (PEP) for tool calls. A policy decision point (PDP) evaluates a normalized action request and returns one of:

- `allow`: execution may proceed;
- `deny`: execution must not proceed;
- `require_approval`: execution must not proceed until a separate approval workflow authorizes this exact action.

The current MVP implements the first two enforcement outcomes and represents approval-required as a non-executing decision. It does not yet implement approval issuance or verification.

## Target architecture

```text
Agent / MCP client
       |
       v
TraceGuard adapter (normalizes identity, tool, operation, resource)
       |
       v
Policy engine (default deny; deny overrides; policy version)
       |
       +---- deny --------------------> return denial
       |
       +---- require approval --------> approval queue (future)
       |
       +---- allow -------------------> tool executor / MCP server
                                           |
                                           v
                                      tool result
       |
       v
Audit event (decision, action id, policy version, argument digest)
```

The current Python package provides the policy engine, guarded callable wrapper and local SQLite audit log. The next adapter should wrap the MCP server/client boundary without changing upstream tool implementations.

## Trust boundaries

1. Agent input is untrusted. Never use model-generated identity or role claims as authoritative.
2. Tool arguments are untrusted and may contain secrets or personal data.
3. The policy configuration and deployment identity are trusted only if protected by the host application's deployment controls.
4. The underlying tool credential is privileged. It should not be exposed to the agent if a gateway can hold it.
5. The audit database is locally controlled and can be modified by a sufficiently privileged host attacker.

## Threats and mitigations

| Threat | MVP mitigation | Remaining gap |
|---|---|---|
| Agent attempts unapproved destructive action | Default-deny, deny-overrides, guarded execution | Caller can bypass if it can invoke tool directly |
| Broad allow rule accidentally overrides a deny | Deny-overrides semantics | Policy review and tests still required |
| Approval-required action executes accidentally | Guard refuses to execute it | No secure approval workflow yet |
| Raw tool arguments leak through logs | Store digest, not raw arguments | Digest may reveal equality or low-entropy values |
| Audit row edited | Hash-chain verification | Whole DB can be rewritten and re-hashed |
| Concurrent audit writes | SQLite transaction with BEGIN IMMEDIATE | Multi-host audit store not supported |
| Spoofed actor identity | Not solved in core | Adapter must bind identity from authenticated host context |
| Tool credential theft | Not solved in core | Use scoped credentials and keep secrets outside agent context |
| Policy/config tampering | Version policy and keep it in deployment control | Signed policy bundles not implemented |

## Non-goals for MVP

- sandboxing arbitrary code;
- prompt-injection detection;
- model evaluation or tracing UI;
- identity provider / SSO;
- credential vault;
- compliance certification;
- distributed immutable audit service.

## Required invariants

1. Only an explicit allow can reach the executor.
2. Deny wins over approval and allow.
3. Approval-required never executes.
4. Missing policy match denies.
5. The decision and policy version are auditable.
6. Raw arguments and secrets are not persisted by default.
7. Adapter tests prove that the underlying tool was not called on deny/approval.

## Approval workflow (future design)

Approval must be bound to the exact action, not merely to a user/session:
- cryptographically random, single-use approval identifier;
- short expiry;
- bind to action ID, canonical request digest, actor, target tool and policy version;
- approver identity comes from authenticated UI/API context;
- record request, approval/rejection, expiry and consumption as separate audit events;
- consume atomically before execution to prevent replay;
- changed arguments require a new approval.

Do not implement approvals with a boolean supplied by the agent.

## MCP adapter design

The first MCP integration should be a wrapper/proxy that:
- obtains actor identity from authenticated transport/session metadata, never tool arguments;
- maps MCP tool name and validated arguments into ActionRequest;
- evaluates policy before forwarding;
- forwards only on allow;
- returns a structured denial for deny;
- returns a structured approval-required response for require_approval;
- logs decision and outcome while redacting sensitive data;
- has integration tests with a fake MCP server proving denied calls never arrive upstream.

Start with stdio/local process transport if it can be done without weakening the boundary. Add remote HTTP transport only after authentication and credential handling are specified.

## Operational guidance

- Pin TraceGuard versions and policy versions.
- Treat policy changes as code review events.
- Use least-privilege tool credentials even behind TraceGuard.
- Restrict write access to the policy and audit database.
- Export periodic audit checkpoints to a separate trust domain before claiming stronger tamper evidence.
