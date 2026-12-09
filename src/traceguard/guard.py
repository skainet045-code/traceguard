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
    def __init__(
        self, policy: PolicyEngine, audit_log: SQLiteAuditLog,
        approval_authority=None,
    ) -> None:
        self.policy = policy
        self.audit_log = audit_log
        self.approval_authority = approval_authority

    def check(self, request: ActionRequest) -> Decision:
        decision = self.policy.evaluate(request)
        self.audit_log.append(request, decision)
        return decision

    def execute(
        self, request: ActionRequest, operation: Callable[[], T], *,
        approval_token: str | None = None,
    ) -> T:
        """Execute only an explicit allow or a valid one-time approval grant."""
        decision = self.policy.evaluate(request)
        if decision.effect == "deny":
            self.audit_log.append(request, decision)
            raise PolicyDenied(decision.reason)
        if decision.effect == "require_approval":
            if not approval_token or self.approval_authority is None:
                self.audit_log.append(request, decision)
                raise ApprovalRequired(decision.reason)
            try:
                self.approval_authority.consume(approval_token, request, decision)
            except PermissionError:
                self.audit_log.append(request, decision)
                raise
            approved = Decision(
                "allow", "approved by a trusted approval authority",
                decision.matched_rules, decision.policy_version,
            )
            self.audit_log.append(request, approved)
            return operation()
        self.audit_log.append(request, decision)
        return operation()
