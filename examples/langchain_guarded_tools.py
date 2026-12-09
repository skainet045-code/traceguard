"""Offline LangChain + TraceGuard example using a fake CRM backend."""
from pathlib import Path
from tempfile import TemporaryDirectory
from traceguard import Guard, PolicyDenied, PolicyEngine, PolicyRule, SQLiteAuditLog
from traceguard.langchain import guarded_structured_tool

def fake_read_customer(customer_id: str) -> str:
    return f"Fake CRM record for customer {customer_id}"

def fake_delete_customer(customer_id: str) -> str:
    return f"Fake deletion for customer {customer_id}"

def main() -> None:
    with TemporaryDirectory() as directory:
        guard = Guard(PolicyEngine([
            PolicyRule("allow", actor="support-session-1", tool="crm.read",
                       operation="read", resource="customer:42"),
            PolicyRule("deny", actor="support-session-1", tool="crm.delete",
                       operation="delete", resource="customer:*"),
        ], version="demo-v1"), SQLiteAuditLog(Path(directory) / "traceguard.db"))
        read_tool = guarded_structured_tool(guard=guard, actor="support-session-1",
            tool_name="crm.read", operation="read",
            resource_resolver=lambda args: f"customer:{args['customer_id']}",
            description="Read a customer record from the demo CRM.",
            func=fake_read_customer)
        delete_tool = guarded_structured_tool(guard=guard, actor="support-session-1",
            tool_name="crm.delete", operation="delete",
            resource_resolver=lambda args: f"customer:{args['customer_id']}",
            description="Delete a customer record from the demo CRM.",
            func=fake_delete_customer)
        print(read_tool.invoke({"customer_id": "42"}))
        try:
            delete_tool.invoke({"customer_id": "42"})
        except PolicyDenied as exc:
            print(f"Blocked by TraceGuard: {exc}")

if __name__ == "__main__":
    main()
