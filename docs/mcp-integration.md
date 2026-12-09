# MCP integration boundary

TraceGuard currently provides an SDK-neutral execution boundary, not a network
proxy or a complete MCP server. This is intentional: MCP SDK APIs can change
independently of the policy engine, while the enforcement contract stays small.

## Integration contract

For every tool handler that can cause a sensitive side effect:

1. Obtain the authenticated principal from the host's trusted request/session
   context. Never accept an `actor` field from the model's tool arguments.
2. Validate and normalize tool arguments using the MCP server framework.
3. Build the resource identifier from validated arguments.
4. Call `MCPToolAdapter.invoke(...)` and pass the actual upstream operation as
   its `upstream` callable.
5. Return the upstream result only after `invoke` returns successfully.

Minimal wiring shape (adapt the handler signature to the MCP SDK version and
host framework you actually use):

```python
from traceguard import Guard, PolicyEngine, PolicyRule, SQLiteAuditLog
from traceguard.mcp_adapter import MCPToolAdapter

guard = Guard(
    PolicyEngine([
        PolicyRule(
            effect="allow",
            actor="authenticated-service-user",
            tool="documents",
            operation="read",
            resource="workspace:public",
        ),
    ]),
    SQLiteAuditLog("traceguard-audit.db"),
)

adapter = MCPToolAdapter(
    guard,
    actor_resolver=lambda trusted_context: trusted_context.authenticated_subject,
    tool="documents",
    operation="read",
    resource_resolver=lambda args: f"workspace:{args['workspace']}",
)

async def read_document_handler(trusted_context, validated_arguments):
    return await adapter.invoke(
        context=trusted_context,
        arguments=validated_arguments,
        upstream=lambda: documents_api.read(
            validated_arguments["workspace"],
            validated_arguments["document_id"],
        ),
    )
```

The example's context attribute and upstream client are placeholders: bind them
to the authenticated identity and actual API client exposed by your host.

## Fail-closed properties

- The actor resolver runs against trusted context before any upstream call.
- Resolver exceptions, missing/invalid identity, and invalid arguments abort
  execution.
- The policy decision is appended to the audit log before the upstream callable
  is invoked.
- Only an explicit `allow` decision invokes upstream.
- `deny`, default-deny, and `require_approval` never invoke upstream.
- Both synchronous and awaitable upstream callables are supported.

The fake-upstream tests assert that deny and approval decisions never reach the
upstream callable and that a model-supplied `actor` argument cannot override
the trusted context identity.

## What this does not guarantee

- It does not intercept calls made directly to the underlying API/client.
  Remove or restrict alternate paths so all sensitive calls cross this boundary.
- It does not authenticate users; the host must authenticate the caller and
  provide trustworthy context.
- It does not implement approval collection, signed approval tokens, replay
  protection, process isolation, network controls, or immutable external audit.
- It does not make an otherwise authorized operation safe.

Treat the adapter as one enforcement component in a layered security design.
