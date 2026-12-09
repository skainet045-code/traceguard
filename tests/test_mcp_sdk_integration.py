"""End-to-end tests through the official MCP Python SDK Streamable HTTP stack."""

import asyncio
import sys
from pathlib import Path

import httpx2

from mcp import Client
from mcp.client.streamable_http import streamable_http_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from examples import mcp_sdk_server as demo


async def _call_tool(token: str, arguments: dict):
    transport = httpx2.ASGITransport(app=demo.mcp.streamable_http_app())
    async with demo.mcp.session_manager.run():
        async with httpx2.AsyncClient(
            transport=transport,
            base_url=demo.RESOURCE,
            headers={"Authorization": f"Bearer {token}"},
        ) as http_client:
            async with Client(
                streamable_http_client(demo.RESOURCE, http_client=http_client)
            ) as client:
                return await client.call_tool("read_document", arguments)


def test_sdk_http_authenticated_allow_reaches_upstream():
    demo.UPSTREAM_CALLS.clear()
    result = asyncio.run(_call_tool(
        "traceguard-demo-alice",
        {"workspace": "public", "path": "guide.md"},
    ))

    assert not result.is_error
    assert demo.UPSTREAM_CALLS == [("public", "guide.md")]


def test_sdk_http_policy_deny_never_reaches_upstream():
    demo.UPSTREAM_CALLS.clear()
    result = asyncio.run(_call_tool(
        "traceguard-demo-bob",
        {"workspace": "public", "path": "guide.md"},
    ))

    assert result.is_error
    assert demo.UPSTREAM_CALLS == []


def test_sdk_http_default_deny_never_reaches_upstream():
    demo.UPSTREAM_CALLS.clear()
    result = asyncio.run(_call_tool(
        "traceguard-demo-alice",
        {"workspace": "private", "path": "secrets.txt"},
    ))

    assert result.is_error
    assert demo.UPSTREAM_CALLS == []
