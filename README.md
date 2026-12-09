# TraceGuard

**A policy enforcement layer for AI-agent tool calls.**

TraceGuard evaluates a proposed tool action before it reaches the tool. It supports explicit allow, deny, and human-approval-required decisions, with a local SQLite audit trail.

> Early developer preview. Not a certified security product and not a replacement for OS isolation, IAM, application authorization, network controls, or human review.

## Why TraceGuard

Agent frameworks can record what an agent did, but an audit dashboard alone does not prevent an unsafe action. TraceGuard is designed to sit at the execution boundary:

`agent -> TraceGuard -> policy decision -> tool`

The integration must route every sensitive tool call through TraceGuard. A caller that can invoke the underlying tool directly can bypass the guard.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install -e ".[dev,mcp]"
pytest
```

```python
from traceguard import ActionRequest, Guard, SQLiteAuditLog, load_policy

policy = load_policy("examples/policy.json")
guard = Guard(policy, SQLiteAuditLog("traceguard.db"))
request = ActionRequest(
    actor="support-agent",
    tool="github",
    operation="read",
    resource="repo:acme/docs",
    arguments={"branch": "main"},
)

decision = guard.check(request)
print(decision.effect, decision.reason)
```

For safe execution, use `Guard.execute` rather than calling a tool after a separate check:

```python
result = guard.execute(request, lambda: github_client.read_repo("acme/docs"))
```

`execute` invokes the callable only for an `allow` decision. It never executes actions requiring approval. Approval workflow/token management is not implemented in this preview.

## Policy regression tests

Run the policy test suite before changing or merging a policy:

```bash
traceguard test --policy examples/policy.json --cases examples/policy-tests.json
```

The command checks expected effects and optional matched rule IDs, exits non-zero on mismatches, and runs in GitHub Actions CI. See [policy testing](docs/policy-testing.md).

## Policy semantics

- Rules use case-sensitive shell-style wildcards (`fnmatch`) for actor, tool, operation, and resource.
- All matching rules are considered. **Deny wins**, then **require_approval**, then **allow**.
- No matching rule means **deny** (default-deny).
- Policy order does not weaken a deny rule.
- Keep policies in version control and review changes like application code.

## Audit log

The SQLite log records decisions, action identifiers, timestamps, policy version, and a SHA-256 digest of canonicalized arguments. It does not store raw argument values.

The hash-linked log is **tamper-evident, not tamper-proof**. An attacker able to rewrite the complete database can recompute the chain. For stronger guarantees, export signed checkpoints to an independently controlled system.

A digest can still reveal equality/correlation and may be guessable for low-entropy inputs. Do not send secrets or unnecessary personal data in action arguments.

## Security boundaries and limitations

1. TraceGuard is effective only when placed at the real tool execution boundary.
2. This package does not sandbox tools, constrain operating-system permissions, or prevent network access.
3. Human approval is represented as a decision only; no approval UI, identity proof, or one-time approval token exists yet.
4. The local SQLite chain is not an immutable/WORM store and has no external checkpointing.
5. The policy engine is intentionally small. Validate policies and test integrations before using them on sensitive systems.
6. Never treat a successful policy decision as proof that the requested operation itself is safe.

Report vulnerabilities privately to the repository owner; do not publish exploit details in an issue.

## MCP integration boundary

`MCPToolAdapter` provides an SDK-neutral boundary for MCP server handlers. The host registers a handler using the MCP SDK version it runs, then calls `adapter.invoke(context=trusted_context, arguments=validated_arguments, upstream=...)`. Configure `actor_resolver` to extract identity from authenticated host/session context; never accept actor identity from model-supplied arguments. The adapter evaluates and audits before invoking upstream, and only explicit `allow` reaches the upstream callable. `deny`, `require_approval`, missing identity, and resolver errors do not forward. This is an integration primitive, not a complete MCP proxy; every path to the underlying tool must pass through it. See `src/traceguard/mcp_adapter.py` and its fake-upstream tests.

## Official MCP Python SDK demo

The repository includes a runnable integration using the official MCP Python SDK v2 and its Streamable HTTP transport. Install the optional extra with `python -m pip install -e ".[dev,mcp]"`, then run `python examples/mcp_sdk_server.py`. The local demo listens on `127.0.0.1:8000`; use bearer token `traceguard-demo-alice` for an allowed request and `traceguard-demo-bob` for a policy-denied request. The demo uses hard-coded fake tokens and a fake upstream backend: **never expose it publicly or reuse those tokens**. Replace the verifier with a real JWT verifier or token-introspection integration before deployment. SDK-level HTTP tests run in CI.

## Project documents

- [Market and buyer research](docs/market-and-buyers.md)
- [Customer discovery interview script](docs/customer-discovery-script.md)
- [Architecture and threat model](docs/architecture-and-threat-model.md)
- [MCP integration and trust boundary](docs/mcp-integration.md)
- [Official MCP SDK demo and security notes](docs/mcp-sdk-demo.md)
- [Policy regression testing](docs/policy-testing.md)
- [Runnable MCP SDK server](examples/mcp_sdk_server.py)

## Roadmap

- [x] Deterministic policy evaluation with default-deny
- [x] Strict JSON policy loader (rejects unknown fields)
- [x] Guarded execution wrapper
- [x] Local hash-linked audit log
- [x] Unit tests, SDK integration tests, and CI policy regression suite
- [ ] Signed, expiring, action-bound approval workflow
- [x] SDK-neutral MCP tool-call boundary adapter (authenticated-context identity; fail-closed forwarding)
- [ ] OpenTelemetry events/export
- [x] Official MCP Python SDK v2 integration demo with authenticated HTTP context and CI tests
- [x] JSON policy regression test harness and CI command
- [ ] Policy bundles, versioning, and integration examples
- [ ] External audit checkpointing

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

Apache-2.0. See [LICENSE](LICENSE).
