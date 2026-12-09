# TraceGuard

**Portable policy decisions and CI tests for AI-agent tool calls.**

TraceGuard is a Python policy enforcement library that evaluates a proposed
tool action before it reaches the underlying tool. It supports explicit
`allow`, `deny`, and `require_approval` decisions, guarded execution,
immutable action snapshots, single-use approval grants, local audit evidence,
static policy linting, and a JSON policy regression test runner.

> Early developer preview. Not a certified security product. It is not a
> replacement for OS isolation, IAM, application authorization, network
> controls, or human review.

## Commercial pilot

TraceGuard is open source under Apache-2.0. The commercial offer is a fixed-scope integration service delivered in the customer's own environment, not a hosted subscription. The initial founding design-partner offer is **€1,500 for a two-week pilot** covering one Python agent and one tool integration. Scope, prerequisites and exclusions are documented in the [paid pilot offer](docs/paid-pilot-offer.md). No payment is collected through this repository.

## The problem it addresses

Agent frameworks can show what an agent did, but an observability dashboard
does not itself prevent an unsafe tool call. TraceGuard provides a small,
portable enforcement point that can be embedded in an existing Python agent
or gateway:

`agent -> TraceGuard -> policy decision -> tool`

The differentiator to validate is not another MCP gateway. It is a reusable
policy engine with predictable semantics and policy tests that can run in CI,
alongside existing agent frameworks and infrastructure.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install -e ".[dev,mcp,signing]"
pytest
traceguard lint --policy examples/policy.json --strict
traceguard test --policy examples/policy.json --cases examples/policy-tests.json
```

Create a guard and use the bound API so the operation consumes the exact
immutable arguments that policy evaluated:

```python
from traceguard import ActionRequest, Guard, SQLiteAuditLog, load_policy

policy = load_policy("examples/policy.json")
guard = Guard(policy, SQLiteAuditLog("traceguard.db"))
request = ActionRequest(
    actor="support-agent",  # derive this from trusted application identity
    tool="github",
    operation="read",
    resource="repo:acme/docs",
    arguments={"repository": "acme/docs", "branch": "main"},
)

result = guard.execute_bound(
    request,
    lambda checked: github_client.read_repo(
        checked.arguments["repository"],
        branch=checked.arguments["branch"],
    ),
)
```

Every `ActionRequest` detaches and freezes nested arguments. The callback
receives the same snapshot used for policy evaluation, approval binding and
audit hashing. Do not close over a second mutable copy of security-relevant
arguments. The compatibility API `execute()` still exists, but cannot protect
against values captured in an external closure.

Do not call `check()` and then independently call the tool: that creates a
check/use gap. Route the actual callable through the bound execution boundary.
Direct calls to the underlying tool can still bypass TraceGuard.

## Policy semantics

- Rules use case-sensitive shell-style wildcards (`fnmatchcase`) for actor,
  tool, operation, and resource.
- All matching rules are considered.
- **Deny wins**, then **require_approval**, then **allow**.
- No matching rule means **deny** (default-deny).
- Policy order does not weaken a deny rule.
- The JSON loader rejects unknown and duplicate keys.
- Keep policies in version control and review changes like application code.

## Static policy linting

Run `traceguard lint --policy policy.json` before regression tests. It flags
unrestricted allow rules as errors and wildcard-scoped allow rules as warnings.
Use `--strict` to make warnings fail CI. The linter is intentionally
conservative: it does not prove a policy safe or solve arbitrary glob overlap.
See [policy linting](docs/policy-linting.md).

## Human approval grants

When policy returns `require_approval`, guarded execution does not run the
operation unless it receives a valid grant from a configured
`ApprovalAuthority`. Grants are HMAC-signed, short-lived, bound to the exact
action and current policy, and consumed once using a SQLite nonce store.

The authority's signing key and `issue()` method must remain in a trusted
approval component outside agent/model control. The library does not provide
an approval UI or prove that a human approved anything; the integrating
application must authenticate the approver and enforce that workflow.

Run the safe local demonstration:

```bash
python examples/approval_demo.py
python examples/approval_demo.py --approve
```

It uses a fake in-memory resource, an ephemeral key and temporary local
databases. It never connects to GitHub or deletes a real resource. See
[approval grants](docs/approval-grants.md) and the
[approval demo notes](docs/approval-demo.md).

## Policy regression tests

Keep expected decisions beside the policy and run them before merge:

```bash
traceguard test --policy examples/policy.json --cases examples/policy-tests.json
```

The command checks expected effects and optional matched rule IDs, exits
non-zero on mismatches, and rejects unknown or duplicate JSON keys. It runs in
GitHub Actions CI. See [policy testing](docs/policy-testing.md).

## Audit log and export

The SQLite log records decisions, action identifiers, timestamps, policy
version, and a SHA-256 digest of canonicalized arguments. It does not store raw
argument values.

Verify the chain and export a verified JSON Lines copy:

```bash
traceguard verify --db traceguard.db
traceguard export --db traceguard.db --output audit.jsonl
```

Export refuses to write if the chain is invalid. The JSONL contains event
metadata, hashes and policy decisions, but never raw tool arguments. Protect
the exported file as security-sensitive operational data.

The hash-linked log is **tamper-evident, not tamper-proof**. An attacker able
to rewrite the complete database can recompute the chain. For stronger evidence, create Ed25519-signed checkpoints and store them in an
independently controlled system. A checkpoint stored beside the database is
not an independent anchor. See [signed audit checkpoints](docs/audit-checkpoints.md).
To compare a signed checkpoint with the actual database history, include `--db traceguard.db` when running `traceguard verify-checkpoint`.

A digest can still reveal equality/correlation and may be guessable for
low-entropy inputs. Do not send secrets or unnecessary personal data in action
arguments.

## MCP integration

`MCPToolAdapter.invoke_bound()` forwards the immutable checked arguments to
the upstream handler, rather than relying on a closure over mutable caller
data. The original `invoke()` method remains for compatibility; prefer the
bound method for security-sensitive integrations.

The repository also contains a runnable example using the official MCP Python
SDK v2 and Streamable HTTP. The example derives the actor from the SDK-verified
access token context, never model arguments. Its static bearer tokens and fake
backend are demo fixtures only: never expose the demo publicly or reuse those
tokens. Replace its verifier with your real JWT verification or token
introspection. The HTTP SDK path is tested in CI. See
[MCP integration](docs/mcp-integration.md),
[immutable request execution](docs/immutable-request-execution.md), and
[the SDK demo notes](docs/mcp-sdk-demo.md).

## LangChain integration

An optional adapter wraps LangChain `StructuredTool` functions with bound policy execution. Actor identity is captured from trusted host context, not model arguments. See [LangChain integration](docs/langchain-integration.md) and run `python examples/langchain_guarded_tools.py` after installing `.[langchain]`.

## OpenTelemetry

Optionally emit policy decision spans to the OpenTelemetry pipeline already
used by your application. Install `.[otel]` when the host configures the SDK,
or `.[otel-otlp]` for the bundled OTLP/HTTP SDK and exporter dependencies.
The runnable `python examples/otel_otlp_demo.py` example reads the standard
`OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_EXPORTER_OTLP_HEADERS` environment
settings; no vendor endpoint or credentials are hard-coded. This can feed an
OTLP-compatible collector or backend such as Grafana/Tempo or Jaeger. Request
identity attributes are off by default; raw arguments and their digests are
never exported. Telemetry failures are isolated from enforcement. See
[OpenTelemetry integration](docs/opentelemetry.md).

## Security boundaries and limitations

1. TraceGuard governs only calls routed through its execution boundary.
2. Bound execution reduces accidental argument TOCTOU bugs but cannot protect
   legacy callbacks that close over mutable external state.
3. It does not sandbox tools, constrain operating-system permissions, or
   prevent network access.
4. It does not authenticate users; the host must supply trusted identity.
5. Approval grants do not establish human intent. The integrating application
   must protect the issuer, key and approver workflow.
6. SQLite audit and nonce stores are local state, not immutable or
   tamper-proof storage. Replay protection is shared only by processes using
   the same protected nonce database.
7. It does not replace IAM, application-level authorization, least-privilege
   credentials, isolation, or network controls.
8. A successful policy decision is not proof that the requested operation
   itself is safe.

Report vulnerabilities privately; do not publish exploit details in an issue.
See [SECURITY.md](SECURITY.md).

## Project documents

- [Market and buyer research](docs/market-and-buyers.md)
- [Customer discovery interview script](docs/customer-discovery-script.md)
- [First design-partner pilot plan](docs/first-pilot-checklist.md)
- [Paid design-partner pilot offer](docs/paid-pilot-offer.md)
- [Architecture and threat model](docs/architecture-and-threat-model.md)
- [Immutable request snapshots and bound execution](docs/immutable-request-execution.md)
- [MCP integration and trust boundary](docs/mcp-integration.md)
- [Official MCP SDK demo and security notes](docs/mcp-sdk-demo.md)
- [Policy linting](docs/policy-linting.md)
- [Policy regression testing](docs/policy-testing.md)
- [One-time approval grants](docs/approval-grants.md)
- [Signed audit checkpoints](docs/audit-checkpoints.md)
- [Runnable approval demo](docs/approval-demo.md)
- [Installation and import troubleshooting](docs/troubleshooting.md)

## Roadmap

- [x] Deterministic policy evaluation with default-deny and deny-overrides
- [x] Strict JSON policy loader (unknown and duplicate keys rejected)
- [x] Immutable action request snapshots and bound execution API
- [x] MCP bound forwarding of policy-checked arguments
- [x] Static policy linter for broad allow rules
- [x] Local hash-linked audit log, verification CLI and verified JSONL export
- [x] Signed, expiring, action-bound, single-use approval grants
- [x] SDK-neutral MCP tool-call adapter
- [x] Official MCP Python SDK v2 HTTP demo and integration tests
- [x] JSON policy regression test harness and CI command
- [x] Ed25519-signed audit checkpoints with offline public-key verification
- [x] OpenTelemetry policy-decision spans and optional OTLP/HTTP exporter example
- [ ] Buyer-validated gateway/framework integrations
- [ ] Stable release after independent integration review

## Development

```bash
python -m pip install -e ".[dev,mcp,signing]"
pytest
traceguard lint --policy examples/policy.json --strict
traceguard test --policy examples/policy.json --cases examples/policy-tests.json
```

Apache-2.0. See [LICENSE](LICENSE).
