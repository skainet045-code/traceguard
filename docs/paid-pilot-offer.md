# TraceGuard — paid design-partner pilot

**A fixed-scope engineering pilot for teams building Python AI agents with
tools that can change business data.**

TraceGuard adds a portable policy decision point in front of selected agent
tool calls. The pilot focuses on enforceable allow/deny/approval decisions and
policy regression tests in CI. It complements an existing agent framework or
gateway; it is not a replacement for IAM, sandboxing or an MCP gateway.

## Founding design-partner offer

**€1,500 fixed pilot fee · 2 weeks · one agent · one tool integration**

This is an initial founding-partner price for the first narrowly scoped
engagement, not a validated market rate. Any work outside the scope below is
quoted separately and requires written agreement before it starts.

### Included

- 60-minute technical scoping and threat-boundary review.
- One Python agent and one tool integration (direct callable or MCP adapter).
- Up to five tool operations mapped to explicit policy rules.
- Trusted actor mapping using the customer's existing authentication context.
- Default-deny policy and reviewed allow/deny/approval test cases.
- CI integration for policy regression tests.
- Local audit configuration and a walkthrough of its tamper-evidence limits.
- One approval workflow walkthrough using the customer's staging or fake
  backend; no production destructive action.
- Integration notes, test results and a handoff session.

### Customer prerequisites

- A technical owner and access to a development/staging environment.
- A reproducible Python agent/tool integration.
- A trusted source of actor identity.
- A test backend or non-production environment.
- A person authorized to review policy and approval semantics.

The customer retains its credentials, infrastructure, data and deployment
control. TraceGuard is installed in the customer's environment. This offer
does not require a TraceGuard-hosted service or a paid hosting subscription.

### Acceptance criteria

The engagement is complete when the agreed in-scope paths are routed through
the guard, the policy regression suite runs in CI, and test evidence shows
that denied and approval-pending requests do not reach the upstream tool.
Any bypass paths or unresolved limitations are documented and handed over.

### Explicit exclusions

- Production security certification, compliance attestation or guarantee
  against all agent attacks.
- Replacing the customer's IAM, SSO, gateway, secrets management, observability
  or sandboxing.
- Hosted control plane, multi-tenant SaaS or 24/7 operations.
- More than one agent or one integration.
- Production destructive operations, incident response or penetration testing.
- Customer-specific features not listed above.

## Payment and scheduling

The pilot fee is **€1,500**, payable in USDT. The USDT amount is calculated
from the EUR fee using the exchange rate agreed on the invoice date. The
proposed payment schedule is 50% to reserve the start date and 50% after the
agreed handoff.

**Network: TRON (TRC20) only**

**USDT receiving address:**
`TXkGZ7837BzS6gXQ1qpqHzdiLaNPcqWfSi`

Do not send USDT over ERC20, BEP20 or any other network to this address.
Before transferring, the customer should verify the network and address
against the invoice. Work begins after the agreed first payment is confirmed.
Invoice details, applicable taxes and final terms are confirmed directly
before work begins. No payment is collected by this repository.

## Technical transparency

TraceGuard is an early developer preview. The local SQLite audit chain is
tamper-evident, not tamper-proof. Approval replay protection is scoped to
processes sharing the protected nonce database. TraceGuard only controls calls
that actually pass through its enforcement boundary. The customer must review
the integration and retain least-privilege credentials and independent
security controls.

## Start a conversation

Open a GitHub issue with the title **Design-partner pilot enquiry** and
include only non-confidential information:
- the agent framework and Python version;
- the tool(s) the agent can call;
- one example of a risky operation (no customer data or secrets);
- the current gateway/IAM controls;
- the desired pilot timeframe.

Do not post credentials, customer data, incident details or confidential
architecture in a public issue. A private contact channel can be agreed before
sharing sensitive technical material.
