"""Command line interface for the filesystem timeline builder."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import indicators
from .parser import load_timeline
from .report import write_outputs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mft-timeline",
        description=(
            "Build a de-duplicated filesystem timeline from $MFT, USN journal and shortcut "
            "CSV exports, and rank entries with defensible heuristic indicators."
        ),
        epilog=(
            "Exit codes: 0 = nothing above --alert-score, 1 = alert score reached, "
            "2 = input error."
        ),
    )
    parser.add_argument("inputs", nargs="+", help="CSV files or directories to load.")
    parser.add_argument("-o", "--output", default="out", help="Output directory (default: out).")
    parser.add_argument(
        "--include-accessed",
        action="store_true",
        help="Include last-access times (high noise on modern Windows).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=20,
        help="Entries to list in the Markdown review list (default: 20).",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=1,
        help="Only export flagged entries scoring at least this much (default: 1).",
    )
    parser.add_argument(
        "--alert-score",
        type=int,
        default=40,
        help="Exit 1 when any entry scores at least this value (default: 40).",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress console summary.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        events, stats = load_timeline(args.inputs, include_accessed=args.include_accessed)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not events:
        print("error: no usable timestamp events were parsed from the inputs", file=sys.stderr)
        return 2

    flagged = indicators.flag_timeline(events)
    flagged.extend(indicators.detect_written_then_deleted(events))
    flagged = indicators.rank(flagged)

    if args.min_score > 1:
        flagged = [item for item in flagged if item.score >= args.min_score]

    written = write_outputs(
        events,
        flagged,
        args.output,
        stats=stats,
        inputs=args.inputs,
        top=args.top,
    )

    max_score = max((item.score for item in flagged), default=0)

    if not args.quiet:
        print(f"records read    : {stats.records}")
        print(f"timeline events : {len(events)}")
        print(
            "sources         : "
            + ", ".join(f"{k}={v}" for k, v in sorted(stats.by_source.items()))
        )
        print(f"flagged events  : {len(flagged)} (max score {max_score})")
        for flag, count in indicators.summarise(flagged).items():
            print(f"  {flag:24} {count}")
        for kind, path in written.items():
            print(f"{kind:13} : {path}")

    return 1 if max_score >= args.alert_score else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
