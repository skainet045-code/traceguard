# Changelog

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
