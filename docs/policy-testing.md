# Policy regression tests

TraceGuard can evaluate a JSON suite of expected policy outcomes before a policy
change is merged. This makes policy behavior testable in local development and
CI without executing any real tools.

## Run

```bash
python -m pip install -e ".[dev]"
traceguard test --policy examples/policy.json --cases examples/policy-tests.json
```

The command exits with status 0 only when every case matches. A mismatch exits
with status 1; malformed policy or test input exits with status 2.

## Case format

A suite contains a non-empty `cases` array. Each case has a name, an action
request, an expected effect, and optionally the exact matching rule IDs:

```json
{
  "cases": [
    {
      "name": "GitHub read is allowed",
      "request": {
        "actor": "support-agent",
        "tool": "github",
        "operation": "read",
        "resource": "repo:acme/docs"
      },
      "expect": "allow",
      "matched_rules": ["github-read"]
    }
  ]
}
```

Allowed effects are `allow`, `deny`, and `require_approval`. Requests require
`actor`, `tool`, `operation`, and `resource`; optional `arguments` and
`action_id` follow the normal `ActionRequest` model. Unknown fields are
rejected rather than silently ignored.

## CI

The repository workflow installs the optional MCP integration extra, runs the
unit and SDK integration tests, then runs the sample policy suite:

```bash
pytest
traceguard test --policy examples/policy.json --cases examples/policy-tests.json
```

Teams can keep policy suites beside policy files, add them to pull-request CI,
and review changes to expected decisions as code. These tests validate policy
evaluation only; they do not prove that every application call path is routed
through TraceGuard or that a tool implementation is safe.
