# Changelog

## Unreleased

- Add signed, expiring, action-bound, single-use approval grants and a safe local approval demo.
- Add strict duplicate-key rejection to policy and policy-test JSON parsing.
- Expand README, architecture and threat-model documentation to reflect the implemented approval workflow and its limits.
- Add policy-loader and policy-test regression tests for duplicate JSON keys.

## 0.1.0 — initial developer preview

- Add default-deny policy evaluation with deny-overrides semantics.
- Add guarded execution that never invokes tools for denied or approval-required actions.
- Add local SQLite hash-linked decision audit log and verification CLI.
- Add SDK-neutral MCP tool-call adapter with trusted-context actor resolution and fail-closed forwarding.
- Add official MCP Python SDK v2 Streamable HTTP integration demo and SDK-level integration tests.
- Add JSON policy regression test harness and CI command.
- Add deterministic unit tests and GitHub Actions CI.

This is an early developer preview, not a production security certification.
