"""Core immutable request and decision models."""

from dataclasses import dataclass, field
from typing import Any, Mapping
from uuid import uuid4


@dataclass(frozen=True, slots=True)
class ActionRequest:
    actor: str
    tool: str
    operation: str
    resource: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    action_id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self) -> None:
        for name in ("actor", "tool", "operation", "resource", "action_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.arguments, Mapping):
            raise TypeError("arguments must be a mapping")


@dataclass(frozen=True, slots=True)
class Decision:
    effect: str
    reason: str
    matched_rules: tuple[str, ...] = ()
    policy_version: str = "v1"
