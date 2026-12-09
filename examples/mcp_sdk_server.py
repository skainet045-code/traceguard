"""Runnable local demo of TraceGuard with the official MCP Python SDK v2.

DEMO ONLY: the static bearer tokens below are intentionally hard-coded so the
example can be exercised locally. Replace StaticDemoTokenVerifier with a real
JWT verifier or token-introspection client before any deployment.
"""

from __future__ import annotations

from pydantic import AnyHttpUrl

from mcp.server import MCPServer
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings

from traceguard import Guard, PolicyEngine, PolicyRule, SQLiteAuditLog
from traceguard.mcp_adapter import MCPToolAdapter

RESOURCE = "http://127.0.0.1:8000/mcp"

# Never reuse these demo tokens outside a local test environment.
DEMO_TOKENS = {
    "traceguard-demo-alice": AccessToken(
        token="traceguard-demo-alice",
        client_id="alice",
        scopes=["documents:read"],
        resource=RESOURCE,
    ),
    "traceguard-demo-bob": AccessToken(
        token="traceguard-demo-bob",
        client_id="bob",
        scopes=["documents:read"],
        resource=RESOURCE,
    ),
}


class StaticDemoTokenVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        return DEMO_TOKENS.get(token)


mcp = MCPServer(
    "TraceGuard MCP demo",
    token_verifier=StaticDemoTokenVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl("https://demo-issuer.example.invalid"),
        resource_server_url=AnyHttpUrl(RESOURCE),
        required_scopes=["documents:read"],
        validate_token_resource=True,
    ),
)

policy = PolicyEngine([
    PolicyRule(
        effect="allow",
        actor="alice",
        tool="documents",
        operation="read",
        resource="workspace:public",
    ),
])

guard = Guard(policy, SQLiteAuditLog("traceguard-mcp-demo.db"))
UPSTREAM_CALLS: list[tuple[str, str]] = []


async def demo_document_backend(workspace: str, path: str) -> str:
    """Fake upstream; replace with the real document API client."""
    UPSTREAM_CALLS.append((workspace, path))
    return f"demo document: {workspace}/{path}"


adapter = MCPToolAdapter(
    guard,
    actor_resolver=lambda principal: principal.client_id,
    tool="documents",
    operation="read",
    resource_resolver=lambda arguments: f"workspace:{arguments['workspace']}",
)


@mcp.tool()
async def read_document(workspace: str, path: str) -> str:
    """Read a document through TraceGuard policy enforcement."""
    # get_access_token() is populated by the SDK only after HTTP bearer-token
    # verification. It is not read from model-controlled tool arguments.
    principal = get_access_token()
    if principal is None:
        raise PermissionError("authenticated principal is required")

    return await adapter.invoke(
        context=principal,
        arguments={"workspace": workspace, "path": path},
        upstream=lambda: demo_document_backend(workspace, path),
    )


if __name__ == "__main__":
    # Bind to loopback only. This is a local integration demo, not deployment
    # guidance. The demo token verifier must be replaced before exposure.
    mcp.run(transport="streamable-http", host="127.0.0.1", port=8000)
