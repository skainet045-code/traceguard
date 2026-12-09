# Troubleshooting

## `ImportError: cannot import name 'Guard' from 'traceguard'`

The current source package exports `Guard` from `traceguard.guard` in
`src/traceguard/__init__.py`. This error usually means Python is loading a
different or stale installation, or a local file/folder named `traceguard`
is shadowing the installed package.

Run these checks in the same environment and with the same Python executable
used to start the application:

```bash
python -c "import sys, traceguard; print(sys.executable); print(traceguard.__file__); print(getattr(traceguard, '__version__', 'version metadata unavailable'))"
python -m pip show traceguard
python -c "from traceguard import Guard, SQLiteAuditLog, load_policy; print('core imports OK')"
```

The printed `traceguard.__file__` should point to the intended installation.
Check the working directory for a local `traceguard.py` file or `traceguard/`
directory that could shadow the package.

To reinstall the current repository version into that same Python environment:

```bash
python -m pip install --no-cache-dir --force-reinstall "traceguard @ git+https://github.com/skainet045-code/traceguard.git"
python -c "from traceguard import Guard, SQLiteAuditLog, load_policy; print('core imports OK')"
```

If the application runs in a container, virtual environment, notebook, or
managed hosting service, run the install command in that application's
runtime—not in a separate local terminal—and restart/redeploy the application
after installation. Ensure the deployment build actually installs the
repository revision you intend to run.

## OpenTelemetry is optional

Do not construct `OpenTelemetryObserver()` unless the OpenTelemetry extra is
installed. The core policy engine does not require OpenTelemetry:

```bash
python -m pip install "traceguard[otel]"
```

For OTLP/HTTP SDK and exporter support, install `traceguard[otel-otlp]`.
Your host application must configure the OpenTelemetry SDK/exporter.

## Minimal core smoke test

This test deliberately avoids optional telemetry and any real external tool:

```python
from traceguard import ActionRequest, Guard, PolicyEngine, PolicyRule, SQLiteAuditLog

policy = PolicyEngine([
    PolicyRule(
        effect="allow",
        actor="smoke-test",
        tool="demo",
        operation="read",
        resource="demo:item",
    )
])
guard = Guard(policy, SQLiteAuditLog("traceguard-smoke-test.db"))
request = ActionRequest(
    actor="smoke-test",
    tool="demo",
    operation="read",
    resource="demo:item",
    arguments={"item": "example"},
)
result = guard.execute_bound(
    request,
    lambda checked: {"status": "ok", "item": checked.arguments["item"]},
)
assert result == {"status": "ok", "item": "example"}
assert guard.audit_log.verify()
print("TraceGuard core smoke test passed")
```

A successful import or smoke test does not certify the deployment as secure.
Route every protected operation through `execute_bound()`, derive actor
identity from trusted application authentication, and retain the platform's
own IAM, isolation, network controls, and monitoring.
