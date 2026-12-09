# Immutable request snapshots and bound execution

Every `ActionRequest` takes a detached snapshot of its argument mapping.
Nested mappings are immutable JSON-compatible dictionaries and arrays become
tuples. Mutating the caller's original objects after request construction
cannot silently change the request that policy evaluates, approval grants bind
to, and audit records hash.

For direct integrations, use `Guard.execute_bound()`:

```python
result = guard.execute_bound(
    request,
    lambda checked: client.read(
        repository=checked.arguments["repository"],
        branch=checked.arguments["branch"],
    ),
)
```

For MCP integrations, use `MCPToolAdapter.invoke_bound()`:

```python
result = await adapter.invoke_bound(
    context=authenticated_context,
    arguments=validated_tool_arguments,
    upstream=lambda checked: filesystem.read(
        workspace=checked["workspace"],
        path=checked["path"],
    ),
)
```

The callback receives the exact immutable request snapshot evaluated by the
guard. It should derive all security-relevant tool arguments exclusively from
that object, not from a mutable closure, global state, or a second untrusted
payload.

The original zero-argument `Guard.execute()` and adapter `invoke()` APIs
remain available for compatibility. They cannot prevent an integration from
closing over mutable external values; migrate security-sensitive integrations
to the bound APIs.

This reduces a class of accidental time-of-check/time-of-use bugs inside the
integration boundary. It does not prevent bypass through direct calls to the
underlying tool, mutable state inside the tool client, compromised host
processes, or policy/configuration changes outside the process.
