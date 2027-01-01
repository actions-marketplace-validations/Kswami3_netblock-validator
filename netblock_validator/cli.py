"""Command-line interface for NetBlock Validator."""

import argparse
import json
import stat
import sys
from collections.abc import Iterator, Sequence
from io import TextIOWrapper
from pathlib import Path
from typing import BinaryIO

from . import __version__
from .validator import MAX_BYTES, MAX_LINE_BYTES, Report, Summary, validate


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netblock-validator",
        description="Validate a local DNS blocklist and compare it with a previous revision.",
        epilog="Exit codes: 0 passed, 1 validation failed, 2 input or usage error.",
        allow_abbrev=False,
    )
    parser.add_argument("candidate", metavar="LIST", help="UTF-8 file, or - for standard input")
    parser.add_argument("--baseline", metavar="FILE", help="previous list, or - for standard input")
    parser.add_argument(
        "--max-drop",
        type=int,
        metavar="PERCENT",
        help="maximum net decrease in unique blocks (default 50)",
    )
    parser.add_argument(
        "--max-removed",
        type=int,
        metavar="PERCENT",
        help="maximum share of old blocks removed, even if replaced",
    )
    parser.add_argument(
        "--protect",
        action="append",
        default=[],
        metavar="HOST",
        help="flag blocks of this name, its parents or its subdomains (repeatable)",
    )
    parser.add_argument("--strict", action="store_true", help="fail on warnings too")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="report format")
    parser.add_argument(
        "--max-findings",
        default=25,
        type=int,
        metavar="N",
        help="show up to N findings, from 0 to 1000 (default 25)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _decode(stream: BinaryIO) -> Iterator[str]:
    # Keep original CR/LF bytes for size checks. Surrogates are rejected by
    # _lines, so a bad UTF-8 sequence is reported on its actual line.
    reader = TextIOWrapper(stream, encoding="utf-8", errors="surrogateescape", newline="")
    try:
        while line := reader.readline(MAX_LINE_BYTES + 1):
            yield line
    finally:
        reader.detach()  # the caller owns the stream, including standard input


def _read(path: str, source: str) -> Iterator[str]:
    if path == "-":
        yield from _decode(sys.stdin.buffer)
        return
    if "://" in path or path.replace("\\", "/").startswith("//"):
        raise ValueError(f"Use a local {source} file, not a URL or network path.")
    try:
        file = Path(path)
        info = file.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Expected a regular {source} file.")
        if info.st_size > MAX_BYTES:
            raise ValueError(f"{source} exceeds 64 MiB.")
        with file.open("rb") as stream:
            yield from _decode(stream)
    except FileNotFoundError:
        raise ValueError(f"Could not find the {source} file.") from None
    except OSError:
        raise ValueError(
            f"Cannot read the {source} file. Check its path and permissions."
        ) from None


def _summary(title: str, summary: Summary) -> str:
    def count(value: int, word: str) -> str:
        return f"{value:,} {word}" + ("" if value == 1 else "s")

    totals = [
        count(summary.blocks, "block"),
        count(summary.exceptions, "exception"),
        count(summary.duplicates, "duplicate"),
        count(summary.conflicts, "conflict"),
    ]
    return f"{title:<10} " + ", ".join(totals)


def _text(report: Report) -> str:
    result = "PASS" if report.passed else "FAIL"
    mode = " (strict)" if report.strict else ""
    rows = [f"{result}{mode}   Errors: {report.errors:,}   Warnings: {report.warnings:,}"]
    if report.baseline:
        rows.append(_summary("Baseline", report.baseline))
    rows.append(_summary("Candidate", report.candidate))
    if diff := report.comparison:
        rows.append(
            f"Change     +{diff.added:,} / -{diff.removed:,} blocks, "
            f"+{diff.exceptions_added:,} / -{diff.exceptions_removed:,} exceptions"
        )
        if report.candidate.duplicates or (report.baseline and report.baseline.duplicates):
            rows.append(
                f"Duplicates {diff.duplicates_new:,} new, {diff.duplicates_existing:,} existing, "
                f"{diff.duplicates_resolved:,} resolved"
            )
        rows.append(f"Net drop   {diff.drop_percent:g}% (limit {report.max_drop}%)")
        limit = f" (limit {report.max_removed}%)" if report.max_removed is not None else ""
        rows.append(f"Removed    {diff.removed_percent:g}% of baseline{limit}")
        for label, names in (("Added", diff.added_sample), ("Removed", diff.removed_sample)):
            if names:
                rows.append(f"{label} sample: {', '.join(names)}")
    elif report.baseline:
        rows.append("Comparison skipped because the baseline has errors.")
    if report.findings:
        rows.append("")
    for issue in report.findings:
        at = issue.source + (f":{issue.line}" if issue.line else "")
        domain = f"{issue.domain} - " if issue.domain else ""
        rows.append(f"{at}  {issue.severity} [{issue.code}] {domain}{issue.message}")
    if report.omitted:
        noun = "finding" if report.omitted == 1 else "findings"
        rows.append(f"{report.omitted:,} more {noun} omitted. Adjust --max-findings for detail.")
    return "\n".join(rows)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.candidate == args.baseline == "-":
        parser.error("Standard input can supply only one of the two lists.")
    if args.baseline is None and (args.max_drop is not None or args.max_removed is not None):
        parser.error("Comparison limits require --baseline.")
    baseline = _read(args.baseline, "baseline") if args.baseline is not None else None
    try:
        report = validate(
            _read(args.candidate, "candidate"),
            baseline=baseline,
            max_drop=50 if args.max_drop is None else args.max_drop,
            max_removed=args.max_removed,
            protect=args.protect,
            strict=args.strict,
            max_findings=args.max_findings,
        )
    except (OSError, ValueError) as exc:
        print(f"netblock-validator: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report.as_dict(), indent=2) if args.format == "json" else _text(report))
    return 0 if report.passed else 1
