# Market and buyer research

Research snapshot: 9 December 2026. This is desk research, not customer validation. Vendor surveys are directional and may reflect sponsor incentives.

## Executive decision

Do **not** position TraceGuard as another LLM observability dashboard. The initial wedge should be a portable policy engine plus a CI policy test harness that teams can embed in existing Python agents and gateways. An MCP adapter is useful as a reference integration, but a generic MCP gateway is not a defensible differentiator.

The market is real but crowded. A generic MCP gateway is not differentiated: open-source projects already include agentgateway, Docker MCP Gateway, IBM ContextForge, Microsoft MCP Gateway, Lasso MCP Gateway and GateRook. Commercial products include Permit MCP Gateway and WorkOS Airlock. TraceGuard must win on ease of embedding, understandable policy semantics, testability, portable audit evidence, and a narrow workflow that existing gateways do not solve well.

## Buyers and pain

### Primary ideal customer profile

A 5–50 person software company or AI implementation agency that:
- ships agentic workflows to paying customers;
- connects agents to tools that can modify customer data or business systems;
- has no dedicated AI security team;
- needs to demonstrate that destructive actions are blocked or approved;
- prefers self-hosted deployment and does not want prompts/tool arguments uploaded to another SaaS.

### Buyer roles

| Role | Why they care | Likely first purchase |
|---|---|---|
| CTO / technical founder | Avoid a production incident caused by an agent | Paid integration or support |
| Staff/platform engineer | One reusable policy boundary across agents/tools | Team license/support |
| Security consultant / AI integrator | Repeatable guardrail they can deploy for clients | Reseller / implementation |
| Head of security / GRC | Evidence, least privilege, approval controls | Later enterprise control plane |

### High-value use cases

1. Read-only agent may inspect CRM but cannot delete contacts.
2. Support agent may draft a refund but a human must approve issuing it.
3. Coding agent may read repositories but cannot change branch protection or secrets.
4. Internal data agent may query approved datasets but must not export sensitive tables.
5. Agent may call tools only within the human user's delegated scope.

## Competitor map

| Product / category | Strength | Implication for TraceGuard |
|---|---|---|
| Langfuse, LangSmith, Arize Phoenix | Tracing, debugging, evaluation and observability | Integrate/export telemetry; do not rebuild dashboards |
| agentgateway, Docker MCP Gateway, IBM ContextForge, Microsoft MCP Gateway, GateRook | Open-source gateway/routing and MCP control surface | agentgateway already documents MCP-specific authorization with CEL, authentication, and deny-overrides; generic gateway functionality is already commoditized |
| Permit MCP Gateway | Policy-backed authorization in front of MCP servers | Direct competition on policy enforcement |
| WorkOS Airlock | Intent/policy evaluation with human escalation | Strong competition on approval and authorization UX |
| Aembit / identity-first agent gateways | Workload identity and credential brokering | Avoid competing on identity infrastructure initially |
| Zenity, Noma, Cranium and broader AI security suites | Enterprise discovery, runtime protection, governance | Too broad and expensive to challenge initially |

The Agent Security Index's 2026 directory lists 109 tools across guardrails, MCP gateways, runtime security, red teaming, agent identity and audit/observability. Its guide distinguishes scanners from gateways: scanners assess components before use; gateways control live calls. This supports a clear category definition, but also confirms crowding.

## Evidence of demand

- Okta's February 2026 survey of 150 IT/security decision-makers reports 69% say security concerns are slowing agent adoption and 57% describe securing agents/apps/workflows as a high-effort challenge. This is a vendor-commissioned survey, so treat it as directional.
- Cloud Security Alliance's April 2026 press release reports 53% of surveyed organizations experienced agent scope violations; the survey was commissioned by a security vendor. It is a signal, not a universal market statistic.
- G2's 2026 report says 48% of respondents require security review before agents are deployed and 52% require human quality review. These are survey responses, not proof of willingness to pay.

## Positioning

**TraceGuard: portable, testable policy decisions for AI-agent tool calls.**

Promise to test with buyers:
- every covered tool call gets a deterministic decision;
- default-deny and deny-overrides semantics;
- approval-required is a distinct non-executing state;
- policies can be tested in CI;
- audit events are local by default and avoid storing raw arguments.

Do not claim:
- prevention of all prompt injection;
- tamper-proof or immutable audit storage;
- complete agent identity management;
- compliance certification;
- security when a tool can be called outside the guard.

## Monetization hypotheses (unvalidated)

1. Free open-source core to reduce adoption friction.
2. Paid onboarding / integration / policy review for small teams.
3. Hosted or self-hosted team control plane only after repeated buyer requests.
4. Enterprise support and audit export after product-market evidence.

Do not build billing, cloud hosting or an enterprise UI before paid discovery. First validate a paid pilot with a real integration.

## Customer discovery plan

Conduct 15 short interviews:
- 8 AI SaaS / agent product teams;
- 4 AI implementation agencies or consultants;
- 3 security/platform engineers.

Ask about the last real incident or near miss, which tool calls are risky, how approvals happen today, what evidence they need, what gateway they already use, and what they would pay to fix the specific workflow. Do not pitch first.

### Go / no-go signals

Proceed to a paid pilot if at least:
- 5 of 15 describe a recent concrete tool-permission or approval failure;
- 3 ask to test the library on a real integration;
- 1 agrees to a paid pilot or a written purchase process with budget owner and timeline.

If buyers already use a gateway that solves the pain, pivot to a plugin/policy pack or integration for that gateway instead of building another gateway.

## Sources

- Okta, *Survey: AI agent security is now a priority for enterprise buyers* (23 Feb 2026): https://www.okta.com/en-au/newsroom/articles/enterprise-buyer-survey-ai-agent-security/
- Cloud Security Alliance, *More Than Half of Organizations Experience AI Agent Scope Violations* (16 Apr 2026): https://cloudsecurityalliance.org/press-releases/2026/04/16/more-than-half-of-organizations-experience-ai-agent-scope-violations-cloud-security-alliance-study-finds
- G2, *2026 AI Agents Insight Report*: https://sell.g2.com/g2-2026-ai-agents-insight-report
- agentgateway, *Authorization* and *MCP authorization* docs: https://agentgateway.dev/docs/kubernetes/latest/documentation/security/authorization/ and https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/mcp-authz/
- IBM ContextForge repository: https://github.com/IBM/mcp-context-forge
- Agent Security Index, *MCP gateway vs MCP scanner* (26 Nov 2026): https://agentsecurityindex.com/guides/mcp-gateway-vs-mcp-scanner/
- SecureAuth, *What Are the Best MCP Gateways in 2026?* (24 Oct 2026): https://secureauth.com/learn/agentic-ai-security/best-mcp-gateways-2026
- AgentSec Directory, *MCP authentication and authorization tools compared*: https://agentsec-directory.vercel.app/guides/mcp-authentication-and-authorization/
- AgentSec Directory, *AI agent tool call guardrails compared*: https://agentsec-directory.vercel.app/guides/ai-agent-tool-call-guardrails/
- G2 report above; all survey percentages should be interpreted with the survey methodology and sponsor context in mind.
