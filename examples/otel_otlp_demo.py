"""Send TraceGuard policy-decision spans through a standard OTLP/HTTP exporter.

Configure OTEL_EXPORTER_OTLP_ENDPOINT and, when required,
OTEL_EXPORTER_OTLP_HEADERS in the environment. No endpoint or credential is
hard-coded here. This example only evaluates a local policy; it calls no tool.
"""
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from traceguard import (
    ActionRequest,
    Guard,
    OpenTelemetryObserver,
    SQLiteAuditLog,
    load_policy,
)


def main() -> None:
    provider = TracerProvider(
        resource=Resource.create({"service.name": "traceguard-demo"})
    )
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)

    try:
        guard = Guard(
            load_policy("examples/policy.json"),
            SQLiteAuditLog(":memory:"),
            observer=OpenTelemetryObserver(),
        )
        decision = guard.check(
            ActionRequest(
                actor="support-agent",
                tool="github",
                operation="read",
                resource="repo:acme/docs",
                arguments={"branch": "main"},
                action_id="otel-local-demo",
            )
        )
        print(f"Policy decision: {decision.effect.value}")
        print("Span exported through the configured OTLP/HTTP endpoint.")
    finally:
        provider.force_flush()
        provider.shutdown()


if __name__ == "__main__":
    main()
