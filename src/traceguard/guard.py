"""Policy guard and safe execution boundary."""

from typing import Callable, TypeVar

from .audit import SQLiteAuditLog
from .models import ActionRequest, Decision
from .policy import PolicyEngine

T = TypeVar("T")


class PolicyDenied(PermissionError):
    pass


class ApprovalRequired(PermissionError):
    pass


class Guard:
    def __init__(self, policy: PolicyEngine, audit_log: SQLiteAuditLog) -> None:
        self.policy = policy
        self.audit_log = audit_log

    def check(self, request: ActionRequest) -> Decision:
        decision = self.policy.evaluate(request)
        self.audit_log.append(request, decision)
        return decision

    def execute(self, request: ActionRequest, operation: Callable[[], T]) -> T:
        """Evaluate, audit, and invoke operation only when policy explicitly allows."""
        decision = self.check(request)
        if decision.effect == "deny":
            raise PolicyDenied(decision.reason)
        if decision.effect == "require_approval":
            raise ApprovalRequired(decision.reason)
        return operation()
