#!/usr/bin/env python3
"""Report likely email view/link trackers in individual raw email files, without a mail store."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from scan_messages import MessageReport, inspect_message, output_reports


def read_source(path: str) -> tuple[str, bytes]:
    if path == "-":
        return "<stdin>", sys.stdin.buffer.read()
    with open(path, "rb") as handle:
        return path, handle.read()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Statically find likely email view/link trackers in single raw email (.eml) files; runs fully offline."
    )
    parser.add_argument("emails", nargs="+", metavar="EMAIL", help="path to a raw email file, or - for stdin")
    parser.add_argument("--format", choices=("text", "json"), default="text", dest="output_format")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    reports: list[MessageReport] = []
    errors: list[tuple[str, Exception]] = []
    for path in args.emails:
        # Hostile message bytes can crash stdlib parsers; scan the remaining files
        # and report every failure loudly with a nonzero exit.
        try:
            label, raw = read_source(path)
            reports.append(inspect_message(raw, label, ""))
        except Exception as error:
            errors.append((path, error))
    output_reports(reports, args.output_format)
    for path, error in errors:
        print(f"error: could not scan {path}: {error!r}", file=sys.stderr)
    return 2 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
