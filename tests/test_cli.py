import json
import sys

import pytest

from traceguard.cli import main


def _write_policy(path, rule):
    path.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")


def test_lint_cli_returns_zero_for_narrow_policy(tmp_path, monkeypatch, capsys):
    policy = tmp_path / "policy.json"
    _write_policy(policy, {
        "effect": "allow", "actor": "agent-1", "tool": "crm",
        "operation": "read", "resource": "account:42",
    })
    monkeypatch.setattr(sys, "argv", ["traceguard", "lint", "--policy", str(policy), "--strict"])
    main()
    assert "0 error(s), 0 warning(s)" in capsys.readouterr().out


def test_lint_cli_strict_fails_on_wildcard_warning(tmp_path, monkeypatch):
    policy = tmp_path / "policy.json"
    _write_policy(policy, {
        "effect": "allow", "tool": "crm", "operation": "read",
    })
    monkeypatch.setattr(sys, "argv", ["traceguard", "lint", "--policy", str(policy), "--strict"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1


def test_lint_cli_fails_on_unrestricted_allow(tmp_path, monkeypatch):
    policy = tmp_path / "policy.json"
    _write_policy(policy, {"effect": "allow"})
    monkeypatch.setattr(sys, "argv", ["traceguard", "lint", "--policy", str(policy)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1
