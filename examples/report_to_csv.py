"""Turn one NetBlock Validator JSON report into a CSV header and one row of counts.

Usage: python report_to_csv.py [REPORT]    REPORT is a file, or - for standard input (default).

A failed validation still gives a row and exit code 0, because the export worked.
Exit code 2 means the input isn't a schema version 1 report. No row is written then.
"""

import csv
import json
import stat
import sys
from pathlib import Path

COMPARED = (
    "added",
    "removed",
    "exceptions_added",
    "exceptions_removed",
)
DUPLICATES = (
    "duplicates_new",
    "duplicates_existing",
    "duplicates_resolved",
)
MAX_REPORT_BYTES = 64 * 1024 * 1024


class ReportError(Exception):
    """The input is not a report this script can use."""


def member(parent: dict, name: str, where: str = "") -> object:
    if name not in parent:
        raise ReportError(f"{where}{name} is missing")
    return parent[name]


def section(report: dict, name: str, *, optional: bool = False) -> dict | None:
    value = member(report, name)
    if value is None and optional:
        return None
    if not isinstance(value, dict):
        raise ReportError(f"{name} must be an object")
    return value


def count(parent: dict, name: str, where: str = "") -> int:
    value = member(parent, name, where)
    # True is an int in Python, and text such as "=1+1" would be a formula in a spreadsheet.
    if type(value) is not int or value < 0:
        raise ReportError(f"{where}{name} must be a nonnegative integer")
    return value


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def reject_constant(_value: str) -> object:
    raise ValueError("invalid JSON constant")


def summary(report: object) -> dict[str, object]:
    """Return the CSV columns in order. None is an empty cell: there was nothing to compare."""
    if not isinstance(report, dict):
        raise ReportError("the report must be a JSON object")
    version = member(report, "schema_version")
    if type(version) is not int or version != 1:
        raise ReportError("schema_version must be 1")
    passed = member(report, "passed")
    if not isinstance(passed, bool):
        raise ReportError("passed must be true or false")

    row: dict[str, object] = {"verdict": "pass" if passed else "fail"}
    # These totals include the findings that --max-findings left out.
    for name in ("errors", "warnings", "omitted"):
        row[name] = count(report, name)
    candidate = section(report, "candidate")
    for name in ("blocks", "exceptions", "duplicates", "conflicts"):
        row[name] = count(candidate, name, "candidate.")
    baseline = section(report, "baseline", optional=True)
    row["baseline_blocks"] = None if baseline is None else count(baseline, "blocks", "baseline.")
    comparison = section(report, "comparison", optional=True)
    if comparison is not None and baseline is None:
        raise ReportError("comparison requires a baseline")
    for name in COMPARED:
        row[name] = None if comparison is None else count(comparison, name, "comparison.")
    # 0.1.0 shares schema_version 1 but omits these duplicate counts.
    has_duplicates = comparison is not None and any(key in comparison for key in DUPLICATES)
    for name in DUPLICATES:
        row[name] = count(comparison, name, "comparison.") if has_duplicates else None
    return row


def main(args: list[str]) -> int:
    if len(args) > 1:
        print("Usage: python report_to_csv.py [REPORT]", file=sys.stderr)
        return 2
    name = args[0] if args else "-"
    try:
        if name == "-":
            data = sys.stdin.buffer.read(MAX_REPORT_BYTES + 1)
        else:
            if "://" in name or name.replace("\\", "/").startswith("//"):
                raise OSError
            info = Path(name).stat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REPORT_BYTES:
                raise OSError
            with open(name, "rb") as file:
                data = file.read(MAX_REPORT_BYTES + 1)
        if len(data) > MAX_REPORT_BYTES:
            raise OSError
    except (OSError, ValueError):
        print("Cannot read the report.", file=sys.stderr)
        return 2
    try:
        report = json.loads(
            data,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (ValueError, RecursionError):
        print("Cannot use the report: it isn't valid JSON.", file=sys.stderr)
        return 2
    try:
        row = summary(report)
    except ReportError as error:
        print(f"Cannot use the report: {error}.", file=sys.stderr)
        return 2
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(row)
    writer.writerow(row.values())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
