"""Version order per ecosystem, and the smallest version that fixes a vulnerability.

PyPI follows PEP 440 (via `packaging`, PyPA's own implementation). npm follows semver 2.0: a
prerelease comes before its release, numeric identifiers compare as numbers and sort before text
ones, and build metadata is ignored.
"""

import re
from collections.abc import Iterable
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


def smallest_fix(ecosystem: str, installed: str, fixed: Iterable[str]) -> str | None:
    """The smallest fixed version above the installed one, or None if there is none.

    A fixed value that can't be read is skipped: OSV sometimes has odd ones, and the others still
    give a usable answer. An installed version that can't be read raises VersionError.
    """
    current = sort_key(ecosystem, installed)
    best: tuple[Ordered, str] | None = None
    for version in fixed:
        try:
            key = sort_key(ecosystem, version)
        except VersionError:
            continue
        if key > current and (best is None or key < best[0]):
            best = (key, version)
    return best[1] if best is not None else None
