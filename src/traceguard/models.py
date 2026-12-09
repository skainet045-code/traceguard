"""Core immutable request and decision models."""

from dataclasses import dataclass, field
from typing import Any, Mapping
from uuid import uuid4


class FrozenDict(dict):
    """JSON-serializable dictionary that rejects mutation."""

    def _immutable(self, *args, **kwargs):
        raise TypeError("action arguments are immutable")

    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = _immutable
    __ior__ = _immutable


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        # Build through dict.__init__ so FrozenDict's mutation guard is bypassed
        # only during construction, never after the instance escapes.
        return FrozenDict({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        raise TypeError("action arguments must contain only JSON-compatible values")
    return value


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
        object.__setattr__(self, "arguments", _freeze(self.arguments))


@dataclass(frozen=True, slots=True)
class Decision:
    effect: str
    reason: str
    matched_rules: tuple[str, ...] = ()
    policy_version: str = "v1"
