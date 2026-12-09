# Changelog

## Unreleased

- Add a strict JSON policy regression suite and `traceguard test` CLI command.
- Run policy regression cases in GitHub Actions alongside unit and MCP SDK integration tests.

## Unreleased

- Add a runnable official MCP Python SDK v2 Streamable HTTP integration demo.
- Derive the policy actor from the SDK-verified bearer-token principal, not model tool arguments.
- Add SDK-level HTTP integration tests for allowed and default-denied tool calls.
- Add an optional MCP SDK dependency extra and run integration tests in CI.

## Unreleased

- Add an SDK-neutral MCP tool-call adapter with trusted-context actor resolution and fail-closed forwarding.
- Add fake-upstream tests proving deny and approval-required decisions never reach the upstream callable.
- Document MCP integration wiring and trust boundaries.

## 0.1.0 — initial developer preview

- Add default-deny policy evaluation with deny-overrides semantics.
- Add guarded execution that never invokes tools for denied or approval-required actions.
- Add local SQLite hash-linked decision audit log and verification CLI.
- Add deterministic unit tests and GitHub Actions CI.

This is an early developer preview, not a production security certification.
