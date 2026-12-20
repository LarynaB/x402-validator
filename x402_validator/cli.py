"""Command-line interface for the x402 payment-requirements validator."""

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .validators import validate_json_bytes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="x402-validator",
        description="Validate x402 HTTP 402 payment-requirements JSON payloads.",
    )
    parser.add_argument(
        "source",
        help="Path to a JSON file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON report.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Report unknown fields inside payment requirements as warnings.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.source == "-":
            raw = sys.stdin.buffer.read()
        else:
            path = Path(args.source)
            if not path.is_file():
                sys.stderr.write(f"ERROR: File not found: {args.source}\n")
                return 2
            raw = path.read_bytes()
    except OSError as exc:
        sys.stderr.write(f"ERROR: Could not read input: {exc}\n")
        return 2

    report = validate_json_bytes(raw, strict=args.strict)
    if args.as_json:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(report.format_text() + "\n")
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
