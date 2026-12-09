"""Deterministic policy evaluation with deny-overrides semantics."""

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Iterable

from .models import ActionRequest, Decision

_EFFECTS = {"allow", "deny", "require_approval"}


@dataclass(frozen=True, slots=True)
class PolicyRule:
    effect: str
    tool: str = "*"
    operation: str = "*"
    resource: str = "*"
    actor: str = "*"
    rule_id: str = "unnamed"

    def __post_init__(self) -> None:
        if self.effect not in _EFFECTS:
            raise ValueError(f"effect must be one of {sorted(_EFFECTS)}")
        for name in ("tool", "operation", "resource", "actor", "rule_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

    def matches(self, request: ActionRequest) -> bool:
        return all((
            fnmatchcase(request.actor, self.actor),
            fnmatchcase(request.tool, self.tool),
            fnmatchcase(request.operation, self.operation),
            fnmatchcase(request.resource, self.resource),
        ))


class PolicyEngine:
    """Evaluate every rule; deny overrides approval, approval overrides allow."""

    def __init__(self, rules: Iterable[PolicyRule], version: str = "v1") -> None:
        self.rules = tuple(rules)
        if not version or not version.strip():
            raise ValueError("version must be a non-empty string")
        ids = [rule.rule_id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule_id values must be unique")
        self.version = version

    def evaluate(self, request: ActionRequest) -> Decision:
        matched = tuple(rule for rule in self.rules if rule.matches(request))
        if not matched:
            return Decision("deny", "default-deny: no policy rule matched", (), self.version)

        effects = {rule.effect for rule in matched}
        if "deny" in effects:
            effect, reason = "deny", "one or more matching rules deny this action"
        elif "require_approval" in effects:
            effect, reason = "require_approval", "matching policy requires human approval"
        else:
            effect, reason = "allow", "one or more matching rules allow this action"

        return Decision(effect, reason, tuple(r.rule_id for r in matched), self.version)
