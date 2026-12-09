"""Command-line utilities."""

import argparse
import sys

from .audit import SQLiteAuditLog


def main() -> None:
    parser = argparse.ArgumentParser(prog="traceguard")
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify the local audit hash chain")
    verify.add_argument("--db", default="traceguard.db", help="SQLite database path")
    args = parser.parse_args()

    if args.command == "verify":
        valid = SQLiteAuditLog(args.db).verify()
        print("Audit chain valid." if valid else "AUDIT CHAIN INVALID.")
        if not valid:
            sys.exit(1)


if __name__ == "__main__":
    main()
