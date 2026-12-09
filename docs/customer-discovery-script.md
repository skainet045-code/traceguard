# Customer discovery interview script

Target length: 20 minutes. Goal: understand existing workflow and budget, not sell TraceGuard.

## Opening

"I'm researching how teams control AI agents that can call business tools. I'm not pitching a product today. I'd like to understand how you handle permissions, risky actions and approvals."

## Questions

1. Tell me about the last agent workflow you shipped or operated.
2. Which tools can it call? Which can modify or delete data?
3. Tell me about the last time an agent attempted an action that was wrong, risky or outside its intended scope.
4. What happened? How was it detected? What was the operational cost?
5. How do you currently decide which agent may call which tool?
6. Which actions require a human? How is approval recorded and bound to the exact action?
7. Which products are already in the path (gateway, IAM, observability, agent framework)?
8. What is missing from those products?
9. Who owns this problem and budget?
10. What would a successful pilot need to prove within 2–4 weeks?

## Avoid leading questions

Do not ask "Would you use TraceGuard?" or "Do you like this idea?" Ask for examples of past behavior, current spend, existing tools and concrete procurement steps.

## Record after each interview

- Company type and approximate team size (no confidential names required)
- Agent framework and tools involved
- Specific failure/near miss
- Current mitigation and why it failed
- Security/audit requirements
- Existing competing product
- Buyer, budget owner and timeline
- Agreed next step
- Evidence strength: anecdote / repeated pain / active project / budgeted purchase

Do not record personal data, customer secrets, credentials or sensitive incident details without explicit permission.

## Decision rule

Count only concrete examples and actions. Compliments and hypothetical interest do not count as validation. Seek at least one paid pilot or documented budgeted procurement path before building a hosted control plane.
