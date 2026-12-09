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


def test_checkpoint_cli_round_trip(tmp_path, monkeypatch, capsys):
    from traceguard.cli import main

    private = tmp_path / "private.key"
    public = tmp_path / "public.key"
    db = tmp_path / "audit.db"
    checkpoint = tmp_path / "checkpoint.json"

    monkeypatch.setattr(sys, "argv", [
        "traceguard", "keygen", "--private-key", str(private),
        "--public-key", str(public),
    ])
    main()
    assert private.stat().st_size == 32
    assert public.stat().st_size == 32

    monkeypatch.setattr(sys, "argv", [
        "traceguard", "checkpoint", "--db", str(db),
        "--private-key", str(private), "--output", str(checkpoint),
    ])
    main()
    monkeypatch.setattr(sys, "argv", [
        "traceguard", "verify-checkpoint", "--checkpoint", str(checkpoint),
        "--public-key", str(public),
    ])
    main()
    assert "Checkpoint signature valid." in capsys.readouterr().out


def test_checkpoint_cli_rejects_duplicate_json_keys(tmp_path, monkeypatch):
    private = tmp_path / "private.key"
    public = tmp_path / "public.key"
    checkpoint = tmp_path / "checkpoint.json"
    private.write_bytes(b"x" * 32)
    public.write_bytes(b"x" * 32)
    checkpoint.write_text('{"format":"x","format":"y"}', encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "traceguard", "verify-checkpoint", "--checkpoint", str(checkpoint),
        "--public-key", str(public),
    ])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
