"""Turn a lockfile or SBOM into one list of packages.

Every parser returns the same thing: the packages it could read, and the lines or entries it
couldn't use with the reason. Nothing is dropped silently, because a package left out is a
vulnerability nobody sees (ARCHITECTURE, Tampering row).
"""

import json
import operator
import re
from dataclasses import dataclass, field
from itertools import accumulate
from typing import Any

MAX_BYTES = 5 * 1024 * 1024
MAX_PACKAGES = 10_000
# Real lockfiles and SBOMs stay under about 10 levels. The cap is checked before parsing, so the
# tree walkers can never hit Python's recursion limit on a hostile file.
MAX_DEPTH = 64
_NOT_BRACKETS = re.compile(r"[^\[\]{}]+")
_OPEN_2_CLOSE_0 = bytes.maketrans(b"[{]}", b"\x02\x02\x00\x00")


class ParseError(ValueError):
    """The file can't be read at all. The message is safe to show to the user."""


@dataclass(frozen=True, order=True)
class Package:
    ecosystem: str  # OSV's names: "PyPI", "npm"
    name: str
    version: str


@dataclass
class Parsed:
    packages: list[Package] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    # Packages the file marks as used in development only. Unmarked means production.
    dev_only: set[Package] = field(default_factory=set)

    def add(self, package: Package, dev_only: bool = False) -> None:
        # The same version can be installed twice; one production copy makes it production.
        if not dev_only:
            self.dev_only.discard(package)
        elif package not in self._seen:
            self.dev_only.add(package)
        if package not in self._seen:
            if len(self.packages) >= MAX_PACKAGES:
                raise ParseError(f"More than {MAX_PACKAGES:,} packages")
            self._seen.add(package)
            self.packages.append(package)

    def __post_init__(self) -> None:
        self._seen: set[Package] = set(self.packages)


def decode(data: bytes) -> str:
    if len(data) > MAX_BYTES:
        raise ParseError(f"File is over {MAX_BYTES // (1024 * 1024)} MB")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseError("File is not UTF-8 text") from None


def json_depth(text: str) -> int:
    # Every step runs in C, so this costs about as much as json.loads. Dropping escaped pairs first
    # means each remaining quote opens or closes a string, so every second piece is outside one.
    outside = "".join(text.replace("\\\\", "").replace('\\"', "").split('"')[::2])
    steps = _NOT_BRACKETS.sub("", outside).encode().translate(_OPEN_2_CLOSE_0)
    # After n brackets with k openers the depth is k - (n - k): the running sum of 2s, minus n.
    return max(map(operator.sub, accumulate(steps), range(1, len(steps) + 1)), default=0)


def load_json(data: bytes) -> Any:
    text = decode(data)
    if json_depth(text) > MAX_DEPTH:
        raise ParseError(f"JSON is nested more than {MAX_DEPTH} levels deep")
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ParseError(f"Not valid JSON (line {e.lineno})") from None


def load_sbom_json(data: bytes, sbom_format: str) -> Any:
    """load_json, with a clear message for the XML form of an SBOM (refused, ARCHITECTURE decision 5)."""
    if data.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):
        raise ParseError(f"{sbom_format} XML is not supported, only JSON")
    return load_json(data)


def pypi_name(name: str) -> str:
    """PEP 503 normal form, which is what OSV matches on."""
    return re.sub(r"[-_.]+", "-", name).lower()
