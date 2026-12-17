"""Turn a lockfile or SBOM into one list of packages.

Every parser returns the same thing: the packages it could read, and the lines or entries it
couldn't use with the reason. Nothing is dropped silently, because a package left out is a
vulnerability nobody sees (ARCHITECTURE, Tampering row).
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any

MAX_BYTES = 5 * 1024 * 1024
MAX_PACKAGES = 10_000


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

    def add(self, package: Package) -> None:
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


def load_json(data: bytes) -> Any:
    text = decode(data)
    try:
        return json.loads(text)
    except RecursionError:
        raise ParseError("JSON is nested too deeply") from None
    except json.JSONDecodeError as e:
        raise ParseError(f"Not valid JSON (line {e.lineno})") from None


def pypi_name(name: str) -> str:
    """PEP 503 normal form, which is what OSV matches on."""
    return re.sub(r"[-_.]+", "-", name).lower()
