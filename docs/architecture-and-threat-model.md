# Architecture and threat model

## Product boundary

TraceGuard is a portable policy enforcement point (PEP) for AI-agent tool
calls. It evaluates a normalized action request and returns one of:

- `allow`: execution may proceed;
- `deny`: execution must not proceed;
- `require_approval`: execution must not proceed until a trusted approval
  component authorizes this exact action.

The Python package includes deterministic policy evaluation, immutable action
snapshots, bound guarded execution, a local SQLite audit log, policy linting
and regression tests, signed one-time approval grants, an SDK-neutral MCP
adapter, and an optional official MCP Python SDK v2 HTTP demo.

## Request path

```text
Agent / application
       |
       v
Trusted host context + validated tool arguments
       |
       v
Detached immutable ActionRequest snapshot
       |
       v
TraceGuard adapter / Guard.execute_bound
       |
       v
Policy engine (default deny; deny overrides approval)
       |
       +---- deny --------------------> return denial
       |
       +---- require approval --------> validate signed one-time grant
       |                                      |
       |                                      v
       |                                consume nonce
       |
       +---- allow -------------------> audit decision
                                              |
                                              v
                              invoke callback with same snapshot
                                              |
                                              v
                                         tool result
```

The policy engine evaluates every matching rule. Deny overrides approval,
approval overrides allow, and no match defaults to deny. Bound execution
audits the decision before invoking the operation. For approval-required
actions, the grant is validated and its nonce consumed atomically before
execution.

## Trust boundaries

1. Agent/model input is untrusted. Never use model-generated identity or role
   claims as authoritative.
2. Tool arguments are untrusted and may contain secrets or personal data.
3. The host application's authentication context is trusted only to the
   extent that the host correctly authenticates and protects it.
4. Policy configuration and deployment identity require host-level access
   controls and change review.
5. The underlying tool credential is privileged. Prefer keeping it outside
   the agent and behind the guarded callable.
6. The audit and approval nonce databases are locally controlled and can be
   modified by a sufficiently privileged host attacker.
7. The approval signing key and issuer are highly trusted. Anyone with the
   key and access to `issue()` can mint grants.

## Threats and mitigations

| Threat | Current mitigation | Remaining gap |
|---|---|---|
| Agent attempts unapproved destructive action | Default-deny, deny-overrides, guarded execution | Direct call paths can bypass the guard |
| Caller mutates arguments after policy evaluation | Detached immutable request snapshots; bound callback receives the checked snapshot | Legacy zero-argument callbacks can close over mutable state |
| Broad allow accidentally overlaps a deny | Deny-overrides semantics and policy linting | Policy review and realistic tests still required |
| Approval-required action executes without grant | Guard refuses execution | Human approval UX and approver authentication belong to host app |
| Approval grant is altered or reused | HMAC signature, action/policy binding, expiry, atomic SQLite nonce | Key compromise or nonce DB rollback/tampering is out of scope |
| Raw tool arguments leak through logs | Store digest, not raw arguments | Digest may reveal equality or low-entropy values |
| Policy JSON contains duplicate keys | Loader rejects duplicate and unknown keys | Policy file integrity and deployment controls remain external |
| Audit row is edited | Hash-chain verification; append refuses to continue if existing rows fail verification | Whole DB can be rewritten and re-hashed; a privileged attacker can still replace the DB and its chain |
| Concurrent local writes | SQLite transaction with BEGIN IMMEDIATE | Multi-host/distributed audit store not supported |
| Spoofed actor identity | MCP example reads SDK-verified token context | Host must implement real token verification and scope/audience checks |
| Tool credential theft | Not solved in core | Use scoped credentials and keep secrets outside agent context |
| Policy/config tampering | Strict parser and versioned policy decisions | Signed policy bundles and protected deployment are not implemented |

## Immutable request snapshots and bound execution

`ActionRequest` copies the top-level and nested mappings into immutable
JSON-compatible mappings and converts arrays to tuples. Mutating the original
caller-owned input after construction does not change the request used for
policy matching, approval digest calculation or audit hashing.

`Guard.execute_bound()` passes that exact request object to the operation
callback. `MCPToolAdapter.invoke_bound()` forwards its immutable argument
mapping to the upstream tool handler. Security-sensitive integrations should
use these APIs and derive all arguments from the callback parameter.

The older `execute()` and adapter `invoke()` interfaces remain for backwards
compatibility. Their zero-argument callbacks can still close over mutable
external state, so TraceGuard cannot guarantee those external values match the
checked snapshot. Bound execution also cannot prevent direct bypass calls,
host-process compromise, or mutable behavior inside the downstream client.

## Approval grant design

A grant contains a version, request digest, matched rule IDs, policy version,
issue and expiry times, and a random nonce. The body is authenticated with
HMAC-SHA256. The request digest covers actor, tool, operation, resource,
arguments and action ID.

The authority rejects malformed/duplicate-key token payloads, expired or
invalid lifetimes, mismatched actions, changed matched rules, and changed
policy versions. Nonces are inserted under a SQLite `BEGIN IMMEDIATE`
transaction with a unique constraint, preventing concurrent replay among
processes sharing the same database.

The signing key must be at least 32 bytes and remain in a trusted component.
The library does not generate or store it. The library cannot prove that a
human approved: the host application must authenticate the approver, present
the exact action and only call `issue()` after the approval decision.

Replay protection is local to the shared nonce database. This is not
distributed consensus. A database rollback or privileged tampering may
undermine replay protection. Key rotation invalidates outstanding grants
because the current API has one active key and no key ring.

## Audit design

The SQLite audit log stores the decision, request metadata, policy version,
timestamps, argument digest and previous/event hashes. Raw argument values
are not persisted by default.

The chain is tamper-evident, not tamper-proof. Each append verifies the
existing chain inside the same write transaction and refuses to extend a chain
that already fails verification. This prevents normal application writes from
silently continuing after detectable row edits. A privileged attacker who can
rewrite the entire database can still recompute the chain. Ed25519-signed
checkpoints are available: creation verifies the chain, and verification uses
only a public key. Checkpoints must be copied to independently controlled storage;
a local file beside the database is not an independent anchor. A compromised
signing key permits forged checkpoints. See [signed audit checkpoints](audit-checkpoints.md).

## Non-goals

- sandboxing arbitrary code or tools;
- prompt-injection detection;
- model evaluation or tracing UI;
- identity provider / SSO or credential vault;
- hosted policy control plane;
- distributed immutable audit service;
- compliance or security certification.

## Required invariants

1. Only an explicit allow or a valid action-bound approval grant can reach
   the guarded callable.
2. Deny wins over approval and allow.
3. Approval-required never executes without a valid, unconsumed grant.
4. Missing policy match denies.
5. The decision and policy version are auditable before the operation runs.
6. Raw arguments and secrets are not persisted by default.
7. Bound execution uses the same immutable request snapshot evaluated by policy.
8. MCP adapter tests prove denied calls never reach the fake upstream.
9. Identity comes from trusted host context, never model tool arguments.

## MCP adapter contract

The SDK-neutral adapter wraps a tool handler and:
- obtains actor identity from authenticated host/session metadata;
- snapshots validated arguments before resource resolution;
- maps tool name, operation, resource and immutable arguments into ActionRequest;
- evaluates policy and records the decision before forwarding;
- forwards only on explicit allow, passing the checked immutable arguments;
- fails closed on identity resolver errors and invalid arguments;
- supports sync and awaitable upstream callables.

The official SDK example demonstrates bearer-token context on Streamable HTTP.
Its static verifier is a local fixture, not a production authentication
implementation. SDK authentication for HTTP does not authenticate stdio;
for stdio, process launch identity and operating-system controls are the
security boundary.

## Operational guidance

- Pin TraceGuard and policy versions.
- Treat policy changes as code review events and maintain regression cases.
- Use least-privilege tool credentials even behind TraceGuard.
- Restrict write access to policy, signing key, audit DB and nonce DB.
- Ensure all sensitive tool call paths pass through the guard.
- Prefer bound execution APIs; do not close over mutable argument payloads.
- Export periodic audit checkpoints to a separate trust domain before
  claiming stronger tamper evidence.
- Test failure modes and rollback/recovery behavior in the host integration.

This project is an early developer preview, not a production security
certification. Review the integration and threat model before using it to
protect real systems.
