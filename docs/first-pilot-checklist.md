# First design-partner pilot

This is a proposed, narrowly scoped pilot plan. It is not evidence that a
customer has agreed to participate, and it does not promise production-grade
security.

## Target pilot

A Python-based AI agent that can call at least one tool with a meaningful
side effect, where the team needs deterministic policy decisions and a
repeatable way to test policy changes.

Good first examples:
- a support agent that can draft but should not issue refunds without approval;
- a coding agent that can read repositories but must not modify protected
  settings;
- an internal operations agent that can read records but must not delete or
  export them without a separate approval step.

Do not start with a broad enterprise rollout, multi-cloud deployment, or a
requirement for TraceGuard to replace an existing gateway.

## Pilot scope (2–4 weeks)

### Week 1 — map and integrate

1. Choose one agent, one tool integration, and 3–5 sensitive operations.
2. Draw every route from the agent to the underlying tool. Identify and close
   direct bypass paths or explicitly exclude them from the pilot.
3. Map authenticated host identities to stable TraceGuard actors.
4. Define resource identifiers and a small versioned policy.
5. Wrap the actual tool call with `Guard.execute()` or the MCP adapter.
6. Keep the tool credential in the host integration, not in the model prompt.
7. Run the existing unit, policy regression and integration tests.

### Week 2 — test and observe

1. Add positive and negative policy cases for every in-scope operation.
2. Test default-deny, deny-overrides and approval-required behavior.
3. Test that denied and pending actions never reach the fake or staging tool.
4. Test approval expiry, replay, changed arguments and changed policy version.
5. Verify the local audit chain and review what metadata/digests are stored.
6. Test failure behavior: policy store unavailable, audit write failure,
   approval store unavailable, resolver failure and upstream timeout.
7. Review results with the technical owner and document unresolved gaps.

Weeks 3–4 are optional for a real staging integration, remediation and a
written handoff. Do not connect a first pilot to destructive production
operations.

## Acceptance criteria

A pilot is successful only if the buyer agrees in advance that these
observable criteria matter:

- Every in-scope tool call is routed through the enforcement boundary.
- The policy has explicit allow/deny/approval cases and unmatched actions
  default-deny.
- The CI policy suite runs on every policy change.
- A denied or approval-pending request is proven not to reach the upstream
  tool.
- Approval grants are action-bound, short-lived and single-use where the
  host approval workflow is integrated.
- The buyer can verify audit-chain consistency and understands its local
  tamper-evidence limitations.
- The team can explain what is and is not protected, including bypass routes.

Capture baseline and end-state evidence: integration time, number of
operations covered, policy tests, blocked test calls, operational friction,
and unresolved gaps.

## Out of scope

- security certification or compliance attestation;
- replacing IAM, SSO, gateways, secrets management or observability;
- prompt-injection detection or arbitrary code sandboxing;
- hosted control plane or multi-tenant SaaS;
- distributed immutable audit or consensus;
- production rollout before the buyer's own security review.

## Commercial validation

Do not invent a standard price before discovery. Ask who owns the problem,
what the current workaround costs, whether budget exists, and what procurement
would require. Offer a paid, fixed-scope integration only after the buyer
confirms the pain and success criteria. Record the amount and procurement
path actually discussed; do not treat compliments or a request for a demo as
purchase intent.

## Pre-flight checklist

- [ ] Buyer confirms a real workflow and a named technical owner.
- [ ] Buyer identifies the specific risky tool operations.
- [ ] Existing gateway/IAM controls are documented.
- [ ] All in-scope call paths and bypasses are mapped.
- [ ] Staging or fake backend is available.
- [ ] Policy and expected test cases are reviewed by the buyer.
- [ ] Approval issuer, signing key and approver identity remain outside
      agent/model control.
- [ ] Data retention and audit metadata are agreed.
- [ ] Pilot success criteria and commercial terms are written down.
- [ ] No production destructive action is enabled by default.

## Stop conditions

Stop or narrow the pilot if the customer cannot establish trusted actor
identity, cannot route all in-scope calls through the guard, cannot protect
the approval key, or expects TraceGuard to provide guarantees it does not
implement. If an existing gateway already solves the concrete problem, test
an integration or policy-pack approach rather than replacing that gateway.
