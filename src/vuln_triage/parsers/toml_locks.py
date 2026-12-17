"""uv.lock and poetry.lock. Both are TOML with one [[package]] table per installed package."""

import tomllib
from typing import Any

from vuln_triage.parsers import Package, Parsed, ParseError, decode, pypi_name


def _load(data: bytes, what: str) -> list[Any]:
    try:
        lock = tomllib.loads(decode(data))
    except tomllib.TOMLDecodeError as e:
        raise ParseError(f"Not valid TOML ({e.args[0][:80]})") from None
    packages = lock.get("package")
    if not isinstance(packages, list):
        raise ParseError(f"Not a {what} (no [[package]] tables)")
    return packages


def _add(result: Parsed, entry: dict[str, Any]) -> None:
    name, version = entry.get("name"), entry.get("version")
    if isinstance(name, str) and name and isinstance(version, str) and version:
        result.add(Package("PyPI", pypi_name(name), version))
    else:
        result.skipped.append(f"package {name!r:.60}: no name or version")


def parse_uv(data: bytes) -> Parsed:
    result = Parsed()
    for entry in _load(data, "uv.lock"):
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        kind = next(iter(source), None) if isinstance(source, dict) else None
        if kind == "registry":
            _add(result, entry)
        elif kind in ("editable", "virtual"):
            continue  # the project itself or a workspace member: its own code, not a dependency
        else:
            result.skipped.append(
                f"package {entry.get('name')!r:.60}: from {kind or 'an unknown source'}, not a registry"
            )
    return result


def parse_poetry(data: bytes) -> Parsed:
    result = Parsed()
    for entry in _load(data, "poetry.lock"):
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        kind = source.get("type") if isinstance(source, dict) else None
        # No source means PyPI; "legacy" is a private index serving PyPI packages.
        if kind in (None, "legacy"):
            _add(result, entry)
        else:
            result.skipped.append(f"package {entry.get('name')!r:.60}: from {kind}, not a registry")
    return result
