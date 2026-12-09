"""Command-line utilities."""
import argparse
import json
import os
import sys
from pathlib import Path

from .audit import SQLiteAuditLog
from .checkpoints import (\n    create_checkpoint, generate_key_pair, verify_checkpoint,\n    verify_checkpoint_against_log,\n)
from .config import load_policy
from .policy_lint import lint_policy
from .policy_tests import run_policy_tests


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _write_new(path: str, data: bytes, mode: int = 0o644) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def main() -> None:
    parser = argparse.ArgumentParser(prog="traceguard")
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify the local audit hash chain")
    verify.add_argument("--db", default="traceguard.db")
    export = sub.add_parser("export", help="export a verified audit log as JSONL")
    export.add_argument("--db", default="traceguard.db")
    export.add_argument("--output", required=True)
    keygen = sub.add_parser("keygen", help="create an Ed25519 checkpoint key pair")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)
    checkpoint = sub.add_parser("checkpoint", help="sign the verified audit-chain head")
    checkpoint.add_argument("--db", default="traceguard.db")
    checkpoint.add_argument("--private-key", required=True)
    checkpoint.add_argument("--output", required=True)
    check = sub.add_parser("verify-checkpoint", help="verify a signed audit checkpoint")
    check.add_argument("--checkpoint", required=True)
    check.add_argument("--public-key", required=True)\n    check.add_argument("--db", help="also verify this database contains the signed checkpoint prefix")
    test = sub.add_parser("test", help="run JSON policy regression cases")
    test.add_argument("--policy", required=True)
    test.add_argument("--cases", required=True)
    lint = sub.add_parser("lint", help="check policies for overly broad allow rules")
    lint.add_argument("--policy", required=True)
    lint.add_argument("--strict", action="store_true")
    args = parser.parse_args()

    if args.command == "verify":
        valid = SQLiteAuditLog(args.db).verify()
        print("Audit chain valid." if valid else "AUDIT CHAIN INVALID.")
        if not valid:
            sys.exit(1)
    elif args.command == "export":
        try:
            count = SQLiteAuditLog(args.db).export_jsonl(args.output)
        except (OSError, ValueError) as exc:
            print(f"Audit export error: {exc}", file=sys.stderr)
            sys.exit(2)
        print(f"Exported {count} verified audit events to {args.output}.")
    elif args.command == "keygen":
        try:
            if Path(args.private_key).resolve() == Path(args.public_key).resolve():
                raise ValueError("private and public key paths must differ")
            private, public = generate_key_pair()
            _write_new(args.private_key, private, 0o600)
            try:
                _write_new(args.public_key, public, 0o644)
            except Exception:
                Path(args.private_key).unlink(missing_ok=True)
                raise
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Key generation error: {exc}", file=sys.stderr)
            sys.exit(2)
        print("Key pair created. Keep the private key offline and separate from the audit database.")
    elif args.command == "checkpoint":
        try:
            signed = create_checkpoint(
                SQLiteAuditLog(args.db), Path(args.private_key).read_bytes()
            )
            _write_new(
                args.output,
                (json.dumps(signed, sort_keys=True, indent=2) + "\n").encode("utf-8"),
            )
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Checkpoint error: {exc}", file=sys.stderr)
            sys.exit(2)
        print(f"Signed checkpoint written to {args.output}; store it outside this host.")
    elif args.command == "verify-checkpoint":
        try:
            document = json.loads(
                Path(args.checkpoint).read_text(encoding="utf-8"),
                object_pairs_hook=_no_duplicate_keys,
            )
            public_key = Path(args.public_key).read_bytes()\n            if args.db and not Path(args.db).is_file():\n                raise FileNotFoundError(f"audit database does not exist: {args.db}")\n            valid = (\n                verify_checkpoint_against_log(document, public_key, SQLiteAuditLog(args.db))\n                if args.db else verify_checkpoint(document, public_key)\n            )
        except (OSError, ValueError, TypeError, RuntimeError) as exc:
            print(f"Checkpoint verification error: {exc}", file=sys.stderr)
            sys.exit(2)
        print(("Checkpoint signature and audit prefix valid." if args.db else "Checkpoint signature valid.") if valid else "CHECKPOINT INVALID.")
        if not valid:
            sys.exit(1)
    elif args.command == "test":
        try:
            policy = load_policy(args.policy)
            passed, total, failures = run_policy_tests(policy, args.cases)
        except (ValueError, TypeError) as exc:
            print(f"Policy test error: {exc}", file=sys.stderr)
            sys.exit(2)
        for failure in failures:
            print(f"FAIL {failure}")
        print(f"{passed}/{total} policy cases passed.")
        if failures:
            sys.exit(1)
    elif args.command == "lint":
        try:
            policy = load_policy(args.policy)
            findings = lint_policy(policy)
        except (ValueError, TypeError) as exc:
            print(f"Policy lint error: {exc}", file=sys.stderr)
            sys.exit(2)
        for finding in findings:
            print(f"{finding.severity.upper()} {finding.code} [{finding.rule_id}]: {finding.message}")
        errors = sum(item.severity == "error" for item in findings)
        warnings = sum(item.severity == "warning" for item in findings)
        print(f"Policy lint: {errors} error(s), {warnings} warning(s).")
        if errors or (args.strict and warnings):
            sys.exit(1)


if __name__ == "__main__":
    main()
