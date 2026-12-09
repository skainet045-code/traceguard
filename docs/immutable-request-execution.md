# Immutable request snapshots and bound execution

Every `ActionRequest` now takes a detached snapshot of its argument mapping.
Nested mappings are immutable JSON-compatible dictionaries and arrays become
tuples. Mutating the caller's original objects after request construction
cannot silently change the request that policy evaluates, approval grants bind
to, and audit records hash.

For integrations that need to execute from the checked values, use
`Guard.execute_bound()`:

```python
result = guard.execute_bound(
    request,
    lambda checked: client.read(
        repository=checked.arguments["repository"],
        branch=checked.arguments["branch"],
    ),
)
```

The callback receives the exact immutable request snapshot evaluated by the
guard. It should derive all security-relevant tool arguments from that object,
not from a mutable closure, global state, or a second untrusted payload.

The original zero-argument `Guard.execute()` API remains available for
compatibility. It cannot prevent an integration from closing over mutable
external values; migrate security-sensitive adapters to `execute_bound()`.

This reduces a class of accidental time-of-check/time-of-use bugs inside the
integration boundary. It does not prevent bypass through direct calls to the
underlying tool, mutable state inside the tool client, compromised host
processes, or policy/configuration changes outside the process.
