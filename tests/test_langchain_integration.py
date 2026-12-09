import asyncio
import pytest
from traceguard import Guard, PolicyDenied, PolicyEngine, PolicyRule, SQLiteAuditLog
from traceguard.langchain import guarded_structured_tool

def make_guard(tmp_path, rules):
    return Guard(PolicyEngine(rules), SQLiteAuditLog(tmp_path / "langchain-audit.db"))

def test_langchain_structured_tool_allows_checked_call(tmp_path):
    guard = make_guard(tmp_path, [PolicyRule("allow", actor="support-session",
        tool="crm.read", operation="read", resource="customer:42")])
    received = []
    def read_customer(customer_id: str, actor: str = "model-data") -> str:
        received.append((customer_id, actor))
        return f"customer:{customer_id}"
    tool = guarded_structured_tool(guard=guard, actor="support-session",
        tool_name="crm.read", operation="read",
        resource_resolver=lambda args: f"customer:{args['customer_id']}",
        description="Read a customer record.", func=read_customer)
    assert tool.invoke({"customer_id": "42", "actor": "untrusted-model-value"}) == "customer:42"
    assert received == [("42", "untrusted-model-value")]

def test_langchain_denial_never_calls_backend(tmp_path):
    guard = make_guard(tmp_path, [PolicyRule("deny", actor="support-session",
        tool="crm.delete", operation="delete", resource="customer:*")])
    called = []
    def delete_customer(customer_id: str) -> str:
        called.append(customer_id)
        return "deleted"
    tool = guarded_structured_tool(guard=guard, actor="support-session",
        tool_name="crm.delete", operation="delete",
        resource_resolver=lambda args: f"customer:{args['customer_id']}",
        description="Delete a customer record.", func=delete_customer)
    with pytest.raises(PolicyDenied):
        tool.invoke({"customer_id": "42"})
    assert called == []

def test_langchain_async_tool_is_guarded(tmp_path):
    guard = make_guard(tmp_path, [PolicyRule("allow", actor="worker-7",
        tool="crm.lookup", operation="read", resource="customer:7")])
    called = []
    async def lookup(customer_id: str) -> str:
        called.append(customer_id)
        return customer_id
    tool = guarded_structured_tool(guard=guard, actor="worker-7",
        tool_name="crm.lookup", operation="read",
        resource_resolver=lambda args: f"customer:{args['customer_id']}",
        description="Look up a customer.", coroutine=lookup)
    assert asyncio.run(tool.ainvoke({"customer_id": "7"})) == "7"
    assert called == ["7"]

def test_langchain_requires_trusted_actor(tmp_path):
    with pytest.raises(ValueError, match="actor"):
        guarded_structured_tool(guard=make_guard(tmp_path, []), actor=" ",
            tool_name="crm.read", operation="read",
            resource_resolver=lambda _args: "customer:1",
            description="Read", func=lambda: "ok")
