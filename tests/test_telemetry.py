import pytest
from traceguard import ActionRequest, Guard, PolicyDenied, PolicyEngine, PolicyRule, SQLiteAuditLog


class Observer:
    def __init__(self): self.events = []
    def record_decision(self, request, decision, outcome):
        self.events.append((request, decision, outcome))


def req():
    return ActionRequest(actor="agent", tool="crm", operation="send",
                         resource="contact:123", arguments={"message": "private"})


def test_observer_records_allowed_decision(tmp_path):
    observer = Observer()
    guard = Guard(PolicyEngine([PolicyRule("allow", tool="crm")]),
                  SQLiteAuditLog(tmp_path / "a.db"), observer=observer)
    assert guard.execute(req(), lambda: "ok") == "ok"
    assert observer.events[0][1].effect == "allow"
    assert observer.events[0][2] == "allowed"


def test_observer_records_denial_without_calling_tool(tmp_path):
    observer = Observer()
    guard = Guard(PolicyEngine([]), SQLiteAuditLog(tmp_path / "a.db"), observer=observer)
    called = []
    with pytest.raises(PolicyDenied):
        guard.execute(req(), lambda: called.append(True))
    assert called == []
    assert observer.events[0][2] == "denied"


def test_observer_failure_does_not_change_enforcement(tmp_path):
    class Broken:
        def record_decision(self, *args): raise RuntimeError("collector down")
    guard = Guard(PolicyEngine([PolicyRule("allow", tool="crm")]),
                  SQLiteAuditLog(tmp_path / "a.db"), observer=Broken())
    assert guard.execute(req(), lambda: "still works") == "still works"


def test_otel_import_is_optional():
    from traceguard.telemetry import OpenTelemetryObserver
    try:
        OpenTelemetryObserver()
    except ImportError as exc:
        assert "traceguard[otel]" in str(exc)


def test_otel_span_contains_decision_metadata_but_not_request_data(monkeypatch):
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from traceguard.telemetry import OpenTelemetryObserver

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(trace, "get_tracer", provider.get_tracer)

    observer = OpenTelemetryObserver()
    request = req()
    decision = PolicyEngine([PolicyRule("allow", tool="crm")]).evaluate(request)
    observer.record_decision(request, decision, "allowed")

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    span = spans[0]
    assert span.name == "traceguard.policy.decision"
    assert span.attributes["traceguard.decision"] == "allow"
    assert span.attributes["traceguard.outcome"] == "allowed"
    assert span.attributes["traceguard.rules.matched_count"] == 1
    assert "traceguard.actor" not in span.attributes
    assert "traceguard.resource" not in span.attributes
    assert "private" not in repr(span.attributes)
    provider.shutdown()
