"""Command-line interface for dist-gate."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__
from .archive import (
    DEFAULT_MAX_MEMBER_BYTES,
    DEFAULT_MAX_MEMBERS,
    DEFAULT_MAX_TOTAL_BYTES,
    ArchiveError,
)
from .comparator import diff_distributions, verify_pair
from .formatters import format_report
from .models import Severity
from .scanner import scan_distribution

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "info", "none")
FORMAT_CHOICES = ("text", "json", "markdown", "github")


def _parse_threshold(value: str) -> Severity | None:
    if value == "none":
        return None
    return Severity(value)


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        choices=FORMAT_CHOICES,
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="Exit with code 1 when any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_MAX_TOTAL_BYTES,
        help=f"Maximum uncompressed archive budget in bytes (default: {DEFAULT_MAX_TOTAL_BYTES}).",
    )
    parser.add_argument(
        "--max-member-bytes",
        type=int,
        default=DEFAULT_MAX_MEMBER_BYTES,
        help=f"Maximum bytes read per member (default: {DEFAULT_MAX_MEMBER_BYTES}).",
    )
    parser.add_argument(
        "--max-members",
        type=int,
        default=DEFAULT_MAX_MEMBERS,
        help=f"Maximum archive member count (default: {DEFAULT_MAX_MEMBERS}).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dist-gate",
        description=(
            "Zero-dependency offline Python wheel & sdist security scanner, "
            "wheel-vs-sdist ghost-code verifier, and version-diff gate."
        ),
    )
    parser.add_argument("--version", action="version", version=f"dist-gate {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_scan = subparsers.add_parser(
        "scan",
        help="Scan a .whl, .tar.gz, .tgz, or .zip Python distribution offline.",
    )
    p_scan.add_argument("artifact", help="Path to the .whl or sdist archive.")
    _add_common_flags(p_scan)

    p_pair = subparsers.add_parser(
        "verify-pair",
        help="Compare an sdist and wheel to catch ghost code or source tampering.",
    )
    p_pair.add_argument("sdist", help="Path to the source distribution (.tar.gz/.zip).")
    p_pair.add_argument("wheel", help="Path to the built wheel (.whl).")
    _add_common_flags(p_pair)

    p_diff = subparsers.add_parser(
        "diff",
        help="Diff two versions of a distribution for newly added risks and capabilities.",
    )
    p_diff.add_argument("old_dist", help="Path to the older distribution archive.")
    p_diff.add_argument("new_dist", help="Path to the newer distribution archive.")
    _add_common_flags(p_diff)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.max_total_bytes <= 0 or args.max_member_bytes <= 0 or args.max_members <= 0:
        print("Error: safety limits (--max-*) must be positive integers.", file=sys.stderr)
        return 2

    threshold = _parse_threshold(args.fail_on)
    try:
        if args.command == "scan":
            report = scan_distribution(
                args.artifact,
                max_total_bytes=args.max_total_bytes,
                max_member_bytes=args.max_member_bytes,
                max_members=args.max_members,
            )
        elif args.command == "verify-pair":
            report = verify_pair(
                args.sdist,
                args.wheel,
                max_total_bytes=args.max_total_bytes,
                max_member_bytes=args.max_member_bytes,
                max_members=args.max_members,
            )
        elif args.command == "diff":
            report = diff_distributions(
                args.old_dist,
                args.new_dist,
                max_total_bytes=args.max_total_bytes,
                max_member_bytes=args.max_member_bytes,
                max_members=args.max_members,
            )
        else:
            parser.print_help(sys.stderr)
            return 2
    except ArchiveError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    output = format_report(report, args.format)
    if output:
        print(output)
    return 1 if report.exceeds(threshold) else 0


if __name__ == "__main__":
    raise SystemExit(main())
