"""Command-line utilities."""

import argparse
import sys

from .audit import SQLiteAuditLog
from .config import load_policy
from .policy_tests import run_policy_tests


def main() -> None:
    parser = argparse.ArgumentParser(prog="traceguard")
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="verify the local audit hash chain")
    verify.add_argument("--db", default="traceguard.db", help="SQLite database path")

    export = sub.add_parser("export", help="export a verified audit log as JSONL")
    export.add_argument("--db", default="traceguard.db", help="SQLite database path")
    export.add_argument("--output", required=True, help="destination JSONL file")

    test = sub.add_parser("test", help="run JSON policy regression cases")
    test.add_argument("--policy", required=True, help="policy JSON file")
    test.add_argument("--cases", required=True, help="policy test cases JSON file")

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


if __name__ == "__main__":
    main()
