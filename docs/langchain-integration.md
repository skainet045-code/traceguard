# LangChain integration

TraceGuard can wrap LangChain StructuredTool functions so policy evaluation
and execution happen in one boundary.

## Install

```bash
python -m pip install "traceguard[langchain]"
```

## Example

```python
from traceguard import Guard, PolicyEngine, PolicyRule, SQLiteAuditLog
from traceguard.langchain import guarded_structured_tool

guard = Guard(
    PolicyEngine([
        PolicyRule("allow", actor="support-session", tool="crm.read",
                   operation="read", resource="customer:42"),
    ]),
    SQLiteAuditLog("traceguard.db"),
)
read_tool = guarded_structured_tool(
    guard=guard, actor="support-session",
    tool_name="crm.read", operation="read",
    resource_resolver=lambda args: f"customer:{args['customer_id']}",
    description="Read a CRM customer.", func=crm_read_customer,
)
```

Pass the resulting tool to a LangChain agent as usual. The actor is captured
from trusted host context, not model arguments. The resource resolver maps
tool input to the protected resource. The wrapped callable receives the
immutable argument snapshot evaluated by TraceGuard.

For async tools, pass an async callable as coroutine=; the same policy boundary
is used for ainvoke.

## Security notes

- Obtain actor from authenticated application/session context. Never construct
  the wrapper using an actor proposed by the model.
- Validate arguments and resource identifiers at the application boundary.
- Only calls through this wrapped StructuredTool are governed. A direct call
  to the original function or an alternate tool path can bypass TraceGuard.
- This integration does not authenticate users, sandbox tools, or replace
  application authorization, IAM, least-privilege credentials, or network
  controls.
- Tests and demo run locally with fake functions; no LLM or API key is needed.

Run the offline demo:

```bash
python examples/langchain_guarded_tools.py
```
