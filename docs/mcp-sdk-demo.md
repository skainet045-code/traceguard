# Official MCP Python SDK v2 integration

TraceGuard ships an executable example using the official MCP Python SDK v2.
It is intentionally a small integration, not a hosted gateway.

## Install and run

From the repository root:

```bash
python -m pip install -e ".[dev,mcp]"
python examples/mcp_sdk_server.py
```

The example binds Streamable HTTP to loopback at
`http://127.0.0.1:8000/mcp`. It registers one tool, `read_document`.

For a local test, call the tool with an Authorization bearer token:

- `traceguard-demo-alice`: policy allows reading `workspace=public`.
- `traceguard-demo-bob`: authentication succeeds, but policy default-denies.
- Alice requesting `workspace=private`: policy default-denies.

All requests use a fake in-process document backend. The test suite drives the
real SDK HTTP app through an in-process ASGI transport and asserts that only
the allowed request reaches the fake backend.

## Where the authenticated identity comes from

The tool handler calls the SDK's `get_access_token()`. That value is populated
by the SDK authorization middleware only after the configured token verifier
accepts the HTTP bearer token. TraceGuard maps the validated token's
`client_id` to its policy actor. The model's tool arguments do not contain or
control this identity.

The example's static token verifier is deliberately a local demonstration
fixture. It is not a production authentication mechanism. Replace it with a
JWT signature verifier or token-introspection client connected to your
organization's authorization server. Keep the token's audience/resource and
scopes validated. Never commit real tokens or secrets.

The SDK's bearer-token authorization applies to Streamable HTTP. It does not
authenticate stdio connections; for stdio, the process launcher and operating
system account are the security boundary. Do not treat the demo's identity
resolver as authentication when running over stdio.

## Security behavior

- Authentication occurs before the MCP tool handler runs.
- The policy actor is derived from the validated SDK access token.
- The adapter audits the policy decision before forwarding.
- Only explicit `allow` invokes the fake backend.
- Default-deny, deny, and approval-required decisions never invoke it.
- A caller with another route to the underlying backend can bypass this
  integration; restrict alternate paths.

This example is not a production deployment template, security certification,
or substitute for IAM, network controls, least-privilege backend credentials,
or runtime isolation.
