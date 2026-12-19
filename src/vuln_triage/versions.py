"""Version order per ecosystem, and the smallest version that fixes a vulnerability.

PyPI follows PEP 440 (via `packaging`, PyPA's own implementation). npm follows semver 2.0: a
prerelease comes before its release, numeric identifiers compare as numbers and sort before text
ones, and build metadata is ignored.
"""

import re
from collections.abc import Sequence
from typing import Any, Protocol

from packaging.version import InvalidVersion, Version

# semver.org's pattern: no leading zeros in numbers, dot-separated prerelease and build parts.
_SEMVER = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?",
    re.ASCII,  # \d would otherwise take digits from any script
)
# Long enough for any real version; stops a crafted one from costing much to compare.
MAX_LENGTH = 128

# (major, minor, patch, (is_release, prerelease identifiers)); an identifier is (is_text, number, text).
type SemverKey = tuple[int, int, int, tuple[int, tuple[tuple[int, int, str], ...]]]


class Ordered(Protocol):
    def __lt__(self, other: Any, /) -> bool: ...
    def __gt__(self, other: Any, /) -> bool: ...


class VersionError(ValueError):
    """A version that can't be read in its ecosystem's scheme. The message is safe to show."""


def semver_key(version: str) -> SemverKey:
    match = _SEMVER.fullmatch(version) if len(version) <= MAX_LENGTH else None
    if match is None:
        raise VersionError(f"{version!r} isn't a semver version")
    major, minor, patch, pre = match.groups()
    if pre is None:
        # A release sorts after every prerelease of the same number.
        return int(major), int(minor), int(patch), (1, ())
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return int(major), int(minor), int(patch), (0, parts)


def sort_key(ecosystem: str, version: str) -> Ordered:
    """Keys from the same ecosystem compare in version order."""
    if ecosystem == "npm":
        return semver_key(version)
    if ecosystem == "PyPI":
        if len(version) > MAX_LENGTH:
            raise VersionError(f"{version[:20]!r}... is too long to be a version")
        try:
            return Version(version)
        except InvalidVersion:
            raise VersionError(f"{version!r} isn't a PEP 440 version") from None
    raise VersionError(f"no version order for {ecosystem}")


def is_affected(ecosystem: str, events: Sequence[tuple[str, str]], version: str) -> bool:
    """Whether OSV range events (introduced, fixed, last_affected) cover this version.

    Events are applied in version order up to the version, as OSV's spec describes. "introduced 0"
    means from the very first version. Events that can't be read are skipped; `limit` only bounds
    git commit ranges, so it's ignored.
    """
    current = sort_key(ecosystem, version)
    affected = any(kind == "introduced" and value == "0" for kind, value in events)
    keyed: list[tuple[Ordered, str]] = []
    for kind, value in events:
        if kind == "limit" or (kind == "introduced" and value == "0"):
            continue
        try:
            keyed.append((sort_key(ecosystem, value), kind))
        except VersionError:
            continue
    keyed.sort(key=lambda event: event[0])
    for key, kind in keyed:
        if key > current:
            break
        if kind == "introduced":
            affected = True
        elif kind == "fixed" or key < current:
            # A fixed version isn't affected; a last_affected one still is, but nothing after it.
            affected = False
    return affected


def first_clear(ecosystem: str, installed: str, ranges: Sequence[Sequence[tuple[str, str]]]) -> str | None:
    """The smallest fixed version above the installed one that none of the ranges covers.

    Taking each advisory's own smallest fix and then the largest of those isn't enough: that
    version can sit inside a later range of another advisory (fixed in 1.0.5, broken again from
    2.0.0 until 2.0.3). None if no fixed version is clear of every range. An installed version that
    can't be read raises VersionError; fixed values that can't be read are skipped.
    """
    current = sort_key(ecosystem, installed)
    candidates: list[tuple[Ordered, str]] = []
    for events in ranges:
        for kind, value in events:
            if kind != "fixed":
                continue
            try:
                key = sort_key(ecosystem, value)
            except VersionError:
                continue
            if key > current:
                candidates.append((key, value))
    candidates.sort(key=lambda c: c[0])
    for _, value in candidates:
        if not any(is_affected(ecosystem, events, value) for events in ranges):
            return value
    return None
