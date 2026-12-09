# Policy linting

Run a static review of allow rules before running the regression suite:

```bash
traceguard lint --policy examples/policy.json
traceguard lint --policy examples/policy.json --strict
```

The linter reports:
- **error — unrestricted-allow:** an allow rule uses wildcard selectors for
  actor, tool, operation and resource.
- **warning — broad-allow:** an allow rule contains one or more wildcard
  selectors. Review whether each wildcard is intentional.

By default, errors return exit code 1 while warnings are informational. With
`--strict`, warnings also return exit code 1, making the command suitable for
a stricter CI gate.

Linting is deliberately conservative. It does not attempt to solve arbitrary
glob-pattern overlap, prove that a policy is safe, or replace reviewed policy
regression cases. It never changes policy evaluation.
