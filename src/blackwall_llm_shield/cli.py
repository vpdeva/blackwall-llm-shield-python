"""Blackwall command-line entry point."""

import argparse
import json
from pathlib import Path
import sys

from .inspection import inspect_extension


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, "Blackwall could not parse the inspection arguments.\n")


def main(argv=None):
    parser = Parser(prog="blackwall", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", allow_abbrev=False, help="Inspect a skill directory or MCP JSON config")
    inspect.add_argument("target", type=Path)
    inspect.add_argument("--policy", required=True, type=Path)
    inspect.add_argument("--id", required=True)
    inspect.add_argument("--manifest", type=Path)
    args = parser.parse_args(argv)

    try:
        report = inspect_extension(args.target, policy_path=args.policy, id=args.id, manifest_path=args.manifest)
    except (OSError, ValueError, RecursionError):
        print("Blackwall could not inspect the input. Check the path, JSON format, policy and inspection limits.", file=sys.stderr)
        return 1
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["allowed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
