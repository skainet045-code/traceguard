# OpenTelemetry integration

TraceGuard emits policy-decision spans through the OpenTelemetry API. The
core `otel` extra adds only the API and leaves SDK/exporter ownership to the
host application.

## Quick start with OTLP/HTTP

For a self-contained Python setup using the standard OTLP HTTP exporter:

```bash
python -m pip install -e ".[otel-otlp]"
```

Set the endpoint and any required headers in the environment. For example:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT="https://otel-collector.example:4318"
# If your collector requires authentication, inject its credential securely:
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer <token>"
python examples/otel_otlp_demo.py
```

Do not commit credentials, tokens, or customer endpoints to source control.
The exporter reads standard OpenTelemetry environment configuration. The
endpoint should be the OTLP/HTTP traces endpoint base expected by the Python
exporter (commonly port 4318); follow your collector's configuration.

The demo configures a `TracerProvider`, `BatchSpanProcessor`, and
`OTLPSpanExporter`, attaches `OpenTelemetryObserver` to TraceGuard, and
evaluates a local policy. It does not execute a tool or contact a real
business system. The provider is flushed and shut down before exit.

## Grafana, Jaeger, and other backends

Use an OTLP-compatible collector or endpoint as the boundary between the
application and your observability backend. Grafana Alloy / Grafana Cloud,
Grafana Tempo, Jaeger deployments with OTLP ingestion, and OpenTelemetry
Collector can be configured as the destination or as a relay. Exact endpoint,
authentication, TLS, retention, and supported protocol depend on the
deployment. TraceGuard does not create accounts, provision infrastructure,
or send data until the host application is configured.

## Attach the observer

If the host already configures OpenTelemetry, install only the API extra:

```bash
python -m pip install -e ".[otel]"
```

```python
from traceguard import Guard, OpenTelemetryObserver, SQLiteAuditLog, load_policy

guard = Guard(
    load_policy("policy.json"),
    SQLiteAuditLog("traceguard.db"),
    observer=OpenTelemetryObserver(),
)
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
