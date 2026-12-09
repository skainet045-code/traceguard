"""Load a TraceGuard policy from a JSON file."""

import json
from pathlib import Path
from typing import Any

from .policy import PolicyEngine, PolicyRule

_ALLOWED_TOP_LEVEL = {"version", "rules"}
_ALLOWED_RULE_FIELDS = {"effect", "tool", "operation", "resource", "actor", "rule_id"}


def load_policy(path: str | Path) -> PolicyEngine:
    """Load and validate a JSON policy document.

    Unknown fields are rejected so a misspelled security constraint cannot be
    silently ignored. Policy files should be reviewed and version-controlled.
    """
    try:
        document: Any = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read policy file: {exc}") from exc

    if not isinstance(document, dict):
        raise ValueError("policy document must be a JSON object")
    unknown = set(document) - _ALLOWED_TOP_LEVEL
    if unknown:
        raise ValueError(f"unknown policy fields: {sorted(unknown)}")
    if not isinstance(document.get("rules"), list):
        raise ValueError("policy document must contain a rules array")

    rules = []
    for index, item in enumerate(document["rules"]):
        if not isinstance(item, dict):
            raise ValueError(f"rule {index} must be a JSON object")
        unknown_fields = set(item) - _ALLOWED_RULE_FIELDS
        if unknown_fields:
            raise ValueError(f"unknown fields in rule {index}: {sorted(unknown_fields)}")
        if "effect" not in item:
            raise ValueError(f"rule {index} is missing effect")
        rules.append(PolicyRule(**item))

    version = document.get("version", "v1")
    if not isinstance(version, str):
        raise ValueError("policy version must be a string")
    return PolicyEngine(rules, version=version)
