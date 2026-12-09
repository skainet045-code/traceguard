# OpenTelemetry integration

Install the optional API dependency:

```bash
python -m pip install -e ".[otel]"
```

Configure an OpenTelemetry SDK and exporter in the host application using
the standard OpenTelemetry Python setup. TraceGuard deliberately does not
choose a collector, endpoint, credentials, or transport.

Attach the observer:

```python
from traceguard import Guard, OpenTelemetryObserver, SQLiteAuditLog, load_policy

guard = Guard(load_policy("policy.json"), SQLiteAuditLog("traceguard.db"),
              observer=OpenTelemetryObserver())
```

Each policy decision emits a `traceguard.policy.decision` span with
`traceguard.decision`, `traceguard.outcome`,
`traceguard.policy.version`, and `traceguard.rules.matched_count`.

Actor, tool, operation, resource and action ID are omitted by default to
reduce disclosure and high-cardinality data. Enable them only after reviewing
data classification and collector access controls:

```python
OpenTelemetryObserver(include_request_attributes=True)
```

Raw arguments, argument digests, approval tokens, signing keys and reason
strings are never exported by this observer. Telemetry is best-effort:
observer/exporter errors are isolated from policy enforcement. The local
SQLite audit log remains the separate decision record. Telemetry delivery is
not guaranteed and is not a durable audit store.

The host owns SDK initialization, sampling, retention, access control,
network egress and exporter shutdown/flush. Do not send events to an
untrusted collector. OpenTelemetry does not replace independent security
controls or the tamper-evident local audit chain.
