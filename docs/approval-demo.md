# Approval-flow demo

Run from the repository root after installing the package:

```bash
python -m pip install -e .
python examples/approval_demo.py
python examples/approval_demo.py --approve
```

The first invocation shows that the policy blocks the request and performs no
operation. The second simulates an operator's explicit approval using a command
line flag, executes against an in-memory fake repository, then demonstrates that
reusing the same grant is rejected.

**Safety:** this example does not connect to GitHub or delete a real resource.
It creates a random ephemeral signing key and temporary SQLite databases that
are discarded at process exit. The flag is only a local demonstration of the
trusted approval boundary; it is not an approval UI, identity system, or
production key-management pattern. In a real integration, a separately
authenticated human-facing component must review the exact action and hold the
HMAC key outside the agent/model process.
