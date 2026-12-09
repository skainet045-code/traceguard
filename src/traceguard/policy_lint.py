"""Static policy checks for overly broad allow rules."""

from dataclasses import dataclass

from .policy import PolicyEngine


@dataclass(frozen=True, slots=True)
class PolicyFinding:
    code: str
    severity: str
    rule_id: str
    message: str


def lint_policy(policy: PolicyEngine) -> tuple[PolicyFinding, ...]:
    """Return deterministic findings without changing policy evaluation.

    The linter is intentionally conservative: wildcard allows are surfaced for
    human review, while an unrestricted allow is an error. It does not attempt
    to prove arbitrary glob-pattern overlap or replace policy regression tests.
    """
    findings = []
    for rule in policy.rules:
        if rule.effect != "allow":
            continue

        selectors = {
            "actor": rule.actor,
            "tool": rule.tool,
            "operation": rule.operation,
            "resource": rule.resource,
        }
        wildcard_fields = [
            name for name, pattern in selectors.items()
            if "*" in pattern or "?" in pattern or "[" in pattern
        ]
        rule_id = rule.rule_id or "<unknown>"

        if len(wildcard_fields) == len(selectors):
            findings.append(PolicyFinding(
                code="unrestricted-allow",
                severity="error",
                rule_id=rule_id,
                message=(
                    "allow rule matches every actor, tool, operation and "
                    "resource; replace it with a narrowly scoped rule"
                ),
            ))
        elif wildcard_fields:
            findings.append(PolicyFinding(
                code="broad-allow",
                severity="warning",
                rule_id=rule_id,
                message=(
                    "allow rule uses wildcard selectors: "
                    + ", ".join(wildcard_fields)
                    + "; verify that each wildcard is intentional"
                ),
            ))

    return tuple(findings)
