"""Optional OpenTelemetry integration for policy decision events."""
from typing import Any


class OpenTelemetryObserver:
    """Emit privacy-conscious decision spans through OpenTelemetry API.

    Request attributes are excluded by default. Raw arguments and digests are
    never exported. The host application configures its own SDK and exporter.
    """

    def __init__(self, *, tracer_name: str = "traceguard", include_request_attributes: bool = False) -> None:
        try:
            from opentelemetry import trace
        except ImportError as exc:
            raise ImportError("Install optional support with: pip install traceguard[otel]") from exc
        self._tracer = trace.get_tracer(tracer_name)
        self.include_request_attributes = include_request_attributes

    def record_decision(self, request: Any, decision: Any, outcome: str) -> None:
        with self._tracer.start_as_current_span("traceguard.policy.decision") as span:
            span.set_attribute("traceguard.decision", decision.effect)
            span.set_attribute("traceguard.outcome", outcome)
            span.set_attribute("traceguard.policy.version", decision.policy_version)
            span.set_attribute("traceguard.rules.matched_count", len(decision.matched_rules))
            if self.include_request_attributes:
                for key, value in (
                    ("action.id", request.action_id), ("actor", request.actor),
                    ("tool", request.tool), ("operation", request.operation),
                    ("resource", request.resource),
                ):
                    span.set_attribute("traceguard." + key, value)
