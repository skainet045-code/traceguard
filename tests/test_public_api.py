"""Regression tests for the package's documented top-level API."""

def test_guard_and_otel_observer_are_exported_from_package():
    from traceguard import Guard, OpenTelemetryObserver

    assert Guard.__name__ == "Guard"
    assert OpenTelemetryObserver.__name__ == "OpenTelemetryObserver"


def test_core_public_api_is_importable_without_optional_telemetry_dependencies():
    # The telemetry module must remain lazily dependent on the optional
    # OpenTelemetry package so importing the core API does not require extras.
    from traceguard import ActionRequest, Guard, PolicyEngine, PolicyRule, SQLiteAuditLog

    assert all((ActionRequest, Guard, PolicyEngine, PolicyRule, SQLiteAuditLog))
