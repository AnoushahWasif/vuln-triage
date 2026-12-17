"""requirements.txt: only exact pins (name==version) are packages; the rest is listed as skipped.

A range like requests>=2.0 isn't resolved: that would mean guessing what pip installs, from an
untrusted file (ARCHITECTURE decision 6).
"""

import re

from vuln_triage.parsers import Package, Parsed, decode, pypi_name

# name, optional [extras], == or ===, version. Markers after ";" are cut off before this runs.
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Lines with comments removed and backslash continuations joined, numbered from 1."""
    lines: list[tuple[int, str]] = []
    pending = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        # pip treats " #" as a comment; a "#" inside a URL fragment has no space before it.
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not pending:
            start = number
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        joined = (pending + line).strip()
        pending = ""
        if joined:
            lines.append((start, joined))
    if pending.strip():
        lines.append((start, pending.strip()))
    return lines


def parse(data: bytes) -> Parsed:
    result = Parsed()
    for number, line in _logical_lines(decode(data)):
        if line.startswith("-"):
            result.skipped.append(f"line {number}: option, not a package ({line.split()[0]})")
            continue
        requirement = line.split(";", 1)[0].strip()
        # Hashes from pip-compile follow the pin on the same logical line.
        requirement = re.split(r"\s+--", requirement, maxsplit=1)[0].strip()
        match = PIN.match(requirement)
        if match:
            result.add(Package("PyPI", pypi_name(match.group(1)), match.group(2)))
            continue
        name = NAME.match(requirement)
        label = name.group(0) if name else requirement[:40]
        result.skipped.append(f"line {number}: {label} is not pinned to one version")
    return result
