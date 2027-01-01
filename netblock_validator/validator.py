"""Validate DNS blocklists and compare distinct domain names between revisions."""

from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from io import StringIO
from typing import Literal

from .parser import Rule, parse_line
from .policy import Policy

MAX_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_NAMES = 1_000_000
SAMPLE_SIZE = 5


@dataclass(frozen=True, slots=True)
class Finding:
    source: str
    line: int | None
    severity: str
    code: str
    message: str
    domain: str | None = None


@dataclass(frozen=True, slots=True)
class Summary:
    lines: int
    blocks: int
    exceptions: int
    duplicates: int
    conflicts: int


@dataclass(frozen=True, slots=True)
class Comparison:
    added: int
    removed: int
    added_sample: list[str]
    removed_sample: list[str]
    exceptions_added: int
    exceptions_removed: int
    drop_percent: float
    removed_percent: float
    duplicates_new: int = 0
    duplicates_existing: int = 0
    duplicates_resolved: int = 0


@dataclass(frozen=True, slots=True)
class Report:
    passed: bool
    errors: int
    warnings: int
    candidate: Summary
    baseline: Summary | None
    comparison: Comparison | None
    findings: list[Finding]
    omitted: int
    max_drop: int
    max_removed: int | None
    strict: bool
    schema_version: int = 1

    def as_dict(self) -> dict:
        """A JSON-compatible report, including totals for omitted findings."""
        return asdict(self)


class _Findings:
    """Bound retained details, reserving space for errors ahead of warnings."""

    def __init__(self, limit: int):
        self.errors = self.warnings = 0
        self.limit = limit
        self._errors: list[Finding] = []
        self._warnings: list[Finding] = []

    def add(self, finding: Finding) -> None:
        if finding.severity == "error":
            self.errors += 1
            bucket = self._errors
        else:
            self.warnings += 1
            bucket = self._warnings
        if len(bucket) < self.limit:
            bucket.append(finding)

    def details(self) -> list[Finding]:
        return (self._errors + self._warnings)[: self.limit]


@dataclass(slots=True)
class _List:
    summary: Summary
    # Positive line = block, negative = exception, zero = unresolved conflict.
    names: dict[str, int]
    duplicates: Counter[Rule]


def _lines(data: str | Iterable[str], source: str) -> Iterator[str]:
    lines = StringIO(data, newline="") if isinstance(data, str) else data
    size = 0
    for line_number, line in enumerate(lines, 1):
        if not isinstance(line, str):
            raise TypeError("Expected text or an iterable of text lines.")
        try:
            length = len(line.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError(f"{source} line {line_number} is not valid UTF-8.") from None
        size += length
        if length > MAX_LINE_BYTES:
            raise ValueError(f"{source} line {line_number} exceeds 64 KiB.")
        if size > MAX_BYTES:
            raise ValueError(f"{source} exceeds 64 MiB.")
        yield line.removeprefix("\ufeff") if line_number == 1 else line


def _scan(
    data: str | Iterable[str],
    source: Literal["candidate", "baseline"],
    policy: Policy,
    findings: _Findings,
    *,
    compare: bool,
) -> _List:
    names: dict[str, int] = {}
    repeated: Counter[Rule] = Counter()
    line_no = duplicates = conflicts = 0
    for line_no, text in enumerate(_lines(data, source), 1):
        rules, problems = parse_line(text)
        for problem in problems:
            findings.add(Finding(source, line_no, problem.severity, problem.code, problem.message))
        for rule in rules:
            name = rule.domain
            issue = policy.check(rule)
            if issue:
                findings.add(
                    Finding(source, line_no, issue.severity, issue.code, issue.message, name)
                )
                continue
            previous = names.get(name)
            if previous is None:
                if len(names) >= MAX_NAMES:
                    raise ValueError(f"{source} exceeds {MAX_NAMES:,} distinct names.")
                names[name] = -line_no if rule.allow else line_no
            elif previous == 0:
                # Already reported both sides of this exact-name conflict.
                continue
            elif (previous < 0) != rule.allow:
                conflicts += 1
                names[name] = 0
                findings.add(
                    Finding(
                        source,
                        line_no,
                        "error",
                        "conflict",
                        f"Block and exception disagree. Review line {abs(previous)} too.",
                        name,
                    )
                )
            else:
                duplicates += 1
                if compare:
                    repeated[rule] += 1
                findings.add(
                    Finding(
                        source,
                        line_no,
                        "warning",
                        "duplicate",
                        f"Already present on line {abs(previous)}. Keep one copy.",
                        name,
                    )
                )

    blocks = sum(value > 0 for value in names.values())
    if not blocks:
        findings.add(
            Finding(
                source, None, "error", "empty-list", "Expected at least one usable block entry."
            )
        )
    summary = Summary(line_no, blocks, len(names) - blocks - conflicts, duplicates, conflicts)
    return _List(summary, names, repeated)


def _difference(left: _List, right: _List) -> tuple[int, list[str], int]:
    """Count names unique to one revision, preserving input order for samples."""
    blocks = exceptions = 0
    sample = []
    for name, marker in left.names.items():
        other = right.names.get(name, 0)
        if marker > 0 and other <= 0:
            blocks += 1
            if len(sample) < SAMPLE_SIZE:
                sample.append(name)
        elif marker < 0 and other >= 0:
            exceptions += 1
    return blocks, sample, exceptions


def _compare(
    old: _List, new: _List, max_drop: int, max_removed: int | None, findings: _Findings
) -> Comparison:
    added, added_sample, new_exceptions = _difference(new, old)
    removed, removed_sample, lost_exceptions = _difference(old, new)
    total = old.summary.blocks
    drop = max(0, total - new.summary.blocks)
    # Thresholds are inclusive. Rounded display values never decide the outcome.
    if 100 * drop > max_drop * total:
        findings.add(
            Finding(
                "comparison",
                None,
                "error",
                "size-drop",
                f"Lost {drop} net blocks out of {total}, above the {max_drop}% drop limit.",
            )
        )
    if max_removed is not None and 100 * removed > max_removed * total:
        findings.add(
            Finding(
                "comparison",
                None,
                "error",
                "removed-limit",
                f"Removed {removed} of {total} original blocks, above the {max_removed}% removal limit.",
            )
        )
    # Count extra occurrences, not distinct names or retained findings.
    existing = sum(min(count, old.duplicates[rule]) for rule, count in new.duplicates.items())
    return Comparison(
        added,
        removed,
        added_sample,
        removed_sample,
        new_exceptions,
        lost_exceptions,
        round(100 * drop / total, 6),
        round(100 * removed / total, 6),
        duplicates_new=new.summary.duplicates - existing,
        duplicates_existing=existing,
        duplicates_resolved=old.summary.duplicates - existing,
    )


def validate(
    candidate: str | Iterable[str],
    *,
    baseline: str | Iterable[str] | None = None,
    max_drop: int = 50,
    max_removed: int | None = None,
    protect: Iterable[str] = (),
    strict: bool = False,
    max_findings: int = 25,
) -> Report:
    """Check UTF-8 text or iterables of lines. Strings are contents, never paths.

    Errors fail validation. Warnings fail only in strict mode. An invalid
    baseline fails the check and prevents a misleading percentage comparison.
    """
    if type(strict) is not bool:
        raise ValueError("strict must be a boolean.")
    for name, value in (("max_drop", max_drop), ("max_removed", max_removed)):
        if value is None and name == "max_removed":
            continue
        if type(value) is not int or not 0 <= value <= 100:
            raise ValueError(f"{name} must be an integer from 0 through 100.")
    if type(max_findings) is not int or not 0 <= max_findings <= 1000:
        raise ValueError("max_findings must be an integer from 0 through 1000.")
    if baseline is None and (max_removed is not None or max_drop != 50):
        raise ValueError("Comparison limits require a baseline.")
    if isinstance(protect, str):
        protect = [protect]
    policy = Policy(protect)
    findings = _Findings(max_findings)
    old = (
        _scan(baseline, "baseline", policy, findings, compare=True)
        if baseline is not None
        else None
    )
    comparable = old is not None and not findings.errors
    new = _scan(candidate, "candidate", policy, findings, compare=comparable)
    comparison = _compare(old, new, max_drop, max_removed, findings) if comparable else None
    details = findings.details()
    return Report(
        not (findings.errors or (strict and findings.warnings)),
        findings.errors,
        findings.warnings,
        new.summary,
        old.summary if old else None,
        comparison,
        details,
        findings.errors + findings.warnings - len(details),
        max_drop,
        max_removed,
        strict,
    )
