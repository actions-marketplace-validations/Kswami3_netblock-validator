"""Classify domain rules without DNS queries or runtime list downloads."""

from functools import cache
from importlib.resources import files

from ._protected import NEVER_BLOCK_APEX, PROTECTED_EXACT, PROTECTED_SUFFIXES
from .parser import Problem, Rule, normalize_domain

_SUFFIX = Problem("public-suffix", "error", "Narrow this rule to a host below the public suffix.")
_ESSENTIAL = Problem("protected", "error", "Remove this block to preserve a protected service.")
_APEX = Problem("protected-apex", "error", "Target a specific host instead of a shared service.")
_CUSTOM = Problem("custom-protected", "error", "This block overlaps a name given with --protect.")


@cache
def _suffix_rules() -> tuple[set[str], set[str], set[str]]:
    exact, wildcards, exceptions = set(), set(), set()
    resource = files(__package__).joinpath("public_suffix_list.dat")
    with resource.open(encoding="utf-8") as data:
        for raw in data:
            name = raw.strip()
            if not name or name.startswith("//"):
                continue
            target = exact
            if name.startswith("!"):
                target, name = exceptions, name[1:]
            elif name.startswith("*."):
                target, name = wildcards, name[2:]
            # Use the same label encoding as the supported ASCII A-labels.
            target.add(name.encode("idna").decode("ascii").lower())
    if not ({"com", "co.uk", "github.io"} <= exact and wildcards and exceptions):
        raise ValueError("Incomplete bundled suffix data. Reinstall NetBlock Validator.")
    return exact, wildcards, exceptions


def is_suffix(name: str) -> bool:
    """Check a suffix or the base of a wildcard in either PSL section."""
    if "." not in name:
        return True
    exact, wildcards, exceptions = _suffix_rules()
    # A rule on the wildcard base can cover every suffix matched by the wildcard.
    return name not in exceptions and (
        name in exact or name in wildcards or name.partition(".")[2] in wildcards
    )


def _parents(name: str):
    while "." in name:
        name = name.partition(".")[2]
        yield name


def _ancestors(names: set[str] | frozenset[str]) -> set[str]:
    return {parent for name in names for parent in _parents(name)}


_ESSENTIAL_ANCESTORS = _ancestors(PROTECTED_SUFFIXES | PROTECTED_EXACT)


class Policy:
    def __init__(self, protect):
        self.custom = {normalize_domain(domain) for domain in protect}
        if any(is_suffix(name) for name in self.custom):
            raise ValueError("--protect needs a hostname below a public suffix.")
        self.custom_ancestors = _ancestors(self.custom)
        self.trees = self.custom | PROTECTED_SUFFIXES

    def check(self, rule: Rule) -> Problem | None:
        name = rule.domain
        if is_suffix(name):
            return _SUFFIX
        if rule.allow:
            return None
        if name in NEVER_BLOCK_APEX:
            return _APEX
        if name in PROTECTED_EXACT or name in _ESSENTIAL_ANCESTORS:
            return _ESSENTIAL
        if name in self.custom_ancestors:
            return _CUSTOM
        part = name
        while "." in part:
            if part in self.trees:
                return _CUSTOM if part in self.custom else _ESSENTIAL
            part = part.partition(".")[2]
        return None
