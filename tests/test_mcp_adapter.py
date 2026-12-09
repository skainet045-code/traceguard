import asyncio

import pytest

from traceguard import (
    ApprovalRequired, Guard, PolicyDenied, PolicyEngine,
    PolicyRule, SQLiteAuditLog,
)
from traceguard.mcp_adapter import MCPToolAdapter


class TrustedContext:
    def __init__(self, subject):
        self.authenticated_subject = subject


def make_adapter(tmp_path, rules, *, actor_resolver=None):
    guard = Guard(PolicyEngine(rules), SQLiteAuditLog(tmp_path / "mcp-audit.db"))
    return MCPToolAdapter(
        guard,
        actor_resolver=actor_resolver or (lambda ctx: ctx.authenticated_subject),
        tool="filesystem",
        operation="write",
        resource_resolver=lambda args: f"workspace:{args['workspace']}",
    )


def test_mcp_adapter_forwards_only_explicit_allow(tmp_path):
    adapter = make_adapter(
        tmp_path, [PolicyRule("allow", actor="service-user", tool="filesystem")]
    )
    forwarded = []

    async def upstream(args):
        forwarded.append(args["path"])
        return "written"

    result = asyncio.run(adapter.invoke_bound(
        context=TrustedContext("service-user"),
        arguments={"workspace": "docs", "path": "readme.md"},
        upstream=upstream,
    ))
    assert result == "written"
    assert forwarded == ["readme.md"]


def test_mcp_adapter_deny_never_reaches_upstream(tmp_path):
    adapter = make_adapter(tmp_path, [PolicyRule("deny", tool="filesystem")])
    called = []

    with pytest.raises(PolicyDenied):
        asyncio.run(adapter.invoke_bound(
            context=TrustedContext("service-user"),
            arguments={"workspace": "docs"},
            upstream=lambda args: called.append(args),
        ))
    assert called == []


def test_mcp_adapter_approval_never_reaches_upstream(tmp_path):
    adapter = make_adapter(
        tmp_path, [PolicyRule("require_approval", tool="filesystem")]
    )
    called = []
    with pytest.raises(ApprovalRequired):
        asyncio.run(adapter.invoke_bound(
            context=TrustedContext("service-user"),
            arguments={"workspace": "docs"},
            upstream=lambda args: called.append(args),
        ))
    assert called == []


def test_mcp_adapter_actor_comes_from_trusted_context_not_arguments(tmp_path):
    adapter = make_adapter(
        tmp_path, [PolicyRule("allow", actor="authenticated-user", tool="filesystem")]
    )
    result = asyncio.run(adapter.invoke_bound(
        context=TrustedContext("authenticated-user"),
        arguments={"workspace": "docs", "actor": "attacker"},
        upstream=lambda args: args["actor"],
    ))
    assert result == "attacker"  # actor field is data, never the trusted principal


def test_mcp_adapter_identity_failure_fails_closed(tmp_path):
    adapter = make_adapter(
        tmp_path,
        [PolicyRule("allow", tool="filesystem")],
        actor_resolver=lambda _ctx: (_ for _ in ()).throw(ValueError("no identity")),
    )
    called = []
    with pytest.raises(ValueError, match="no identity"):
        asyncio.run(adapter.invoke_bound(
            context=object(),
            arguments={"workspace": "docs"},
            upstream=lambda args: called.append(args),
        ))
    assert called == []


def test_mcp_adapter_rejects_non_mapping_arguments(tmp_path):
    adapter = make_adapter(tmp_path, [PolicyRule("allow", tool="filesystem")])
    with pytest.raises(TypeError, match="arguments"):
        asyncio.run(adapter.invoke_bound(
            context=TrustedContext("service-user"),
            arguments=[],  # type: ignore[arg-type]
            upstream=lambda args: None,
        ))


def test_mcp_adapter_propagates_upstream_error_without_fallback(tmp_path):
    adapter = make_adapter(
        tmp_path, [PolicyRule("allow", actor="service-user", tool="filesystem")]
    )
    calls = []

    async def upstream(args):
        calls.append("called")
        raise RuntimeError("upstream unavailable")

    with pytest.raises(RuntimeError, match="upstream unavailable"):
        asyncio.run(adapter.invoke_bound(
            context=TrustedContext("service-user"),
            arguments={"workspace": "docs"},
            upstream=upstream,
        ))
    assert calls == ["called"]


def test_mcp_adapter_propagates_cancellation_without_retry(tmp_path):
    adapter = make_adapter(
        tmp_path, [PolicyRule("allow", actor="service-user", tool="filesystem")]
    )
    calls = []

    async def upstream(args):
        calls.append("called")
        raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(adapter.invoke_bound(
            context=TrustedContext("service-user"),
            arguments={"workspace": "docs"},
            upstream=upstream,
        ))
    assert calls == ["called"]


def test_bound_adapter_uses_snapshot_when_caller_mutates_original(tmp_path):
    adapter = make_adapter(
        tmp_path, [PolicyRule("allow", actor="service-user", tool="filesystem")]
    )
    arguments = {"workspace": "docs", "path": "safe.txt"}

    def upstream(checked):
        arguments["path"] = "admin-secrets.txt"
        return checked["path"]

    result = asyncio.run(adapter.invoke_bound(
        context=TrustedContext("service-user"),
        arguments=arguments,
        upstream=upstream,
    ))
    assert result == "safe.txt"
    assert arguments["path"] == "admin-secrets.txt"
