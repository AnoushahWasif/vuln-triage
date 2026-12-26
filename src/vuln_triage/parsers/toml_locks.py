"""uv.lock and poetry.lock. Both are TOML with one [[package]] table per installed package.

poetry.lock says which groups each package belongs to. uv.lock doesn't, so parse_uv walks from the
project's own dependencies: what only its development groups reach is development only.
"""

import tomllib
from collections import defaultdict
from typing import Any

from vuln_triage.parsers import Package, Parsed, ParseError, decode, pypi_name

# Groups can have any name and some are deployed ("server", "worker"), so only these count.
DEV_GROUPS = {
    "dev", "develop", "development", "test", "tests", "testing", "lint", "linting", "format", "typing",
    "types", "typecheck", "docs", "doc", "documentation", "coverage", "pre-commit", "benchmark", "benchmarks",
}  # fmt: skip
PROJECT = ("editable", "virtual")  # uv's sources for the project itself and workspace members
Request = tuple[str, str | None]


def _load(data: bytes, what: str) -> tuple[dict[str, Any], list[Any]]:
    try:
        lock = tomllib.loads(decode(data))
    except tomllib.TOMLDecodeError as e:
        raise ParseError(f"Not valid TOML ({e.args[0][:80]})") from None
    packages = lock.get("package")
    if not isinstance(packages, list):
        raise ParseError(f"Not a {what} (no [[package]] tables)")
    return lock, packages


def _add(result: Parsed, entry: dict[str, Any], dev_only: bool) -> None:
    name, version = entry.get("name"), entry.get("version")
    if isinstance(name, str) and name and isinstance(version, str) and version:
        result.add(Package("PyPI", pypi_name(name), version), dev_only)
    else:
        result.skipped.append(f"package {name!r:.60}: no name or version")


def _source(entry: dict[str, Any]) -> str | None:
    source = entry.get("source")
    return next(iter(source), None) if isinstance(source, dict) else None


def _table(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _named(entry: dict[str, Any]) -> Request:
    version = entry.get("version")  # uv leaves it out for a project with a dynamic version
    return pypi_name(str(entry.get("name"))), version if isinstance(version, str) else None


def _requests(dependencies: object) -> list[Request]:
    """The name and, when the lock has several versions of it, the version of each dependency."""
    if not isinstance(dependencies, list):
        return []
    return [_named(d) for d in dependencies if isinstance(d, dict) and isinstance(d.get("name"), str)]


def _needs(entry: dict[str, Any]) -> list[Request]:
    # Every extra counts, asked for or not: at worst a development package is shown as production.
    extras = _table(entry.get("optional-dependencies")).values()
    return [*_requests(entry.get("dependencies")), *(r for extra in extras for r in _requests(extra))]


def _reached(start: list[Request], entries: dict[str, list[dict[str, Any]]]) -> set[Request]:
    """Name and version of everything these dependencies install. Each request is followed once, so
    cycles end and a crafted lock can't multiply the work."""
    seen, found = set(start), set[Request]()
    stack = list(seen)
    while stack:
        name, version = stack.pop()
        for entry in entries.get(name, []):
            if version is None or entry.get("version") == version:
                found.add(_named(entry))
                new = set(_needs(entry)) - seen
                seen |= new
                stack.extend(new)
    return found


def _uv_dev_only(lock: dict[str, Any], packages: list[Any]) -> set[Request]:
    entries: dict[str, list[dict[str, Any]]] = defaultdict(list)
    production: list[Request] = []
    development: list[Request] = []
    # A project with no [project] table keeps its requirements and groups in the manifest.
    manifest = _table(lock.get("manifest"))
    production += _requests(manifest.get("requirements"))
    groups = [_table(manifest.get("dependency-groups"))]
    for entry in packages:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        entries[pypi_name(entry["name"])].append(entry)
        if _source(entry) in PROJECT:
            production += _needs(entry)
            groups.append(_table(entry.get("dev-dependencies")))
    for name, dependencies in (item for table in groups for item in table.items()):
        (development if name.lower() in DEV_GROUPS else production).extend(_requests(dependencies))
    return _reached(development, entries) - _reached(production, entries)


def parse_uv(data: bytes) -> Parsed:
    result = Parsed()
    lock, packages = _load(data, "uv.lock")
    dev_only = _uv_dev_only(lock, packages)
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        kind = _source(entry)
        if kind == "registry":
            _add(result, entry, _named(entry) in dev_only)
        elif kind in PROJECT:
            continue  # the project itself or a workspace member: its own code, not a dependency
        else:
            result.skipped.append(
                f"package {entry.get('name')!r:.60}: from {kind or 'an unknown source'}, not a registry"
            )
    return result


def _poetry_dev_only(entry: dict[str, Any]) -> bool:
    groups = entry.get("groups")
    if isinstance(groups, list) and groups:
        return all(isinstance(g, str) and g.lower() in DEV_GROUPS for g in groups)
    return entry.get("category") == "dev"  # before Poetry 1.5; 1.5 to 1.8 record neither


def parse_poetry(data: bytes) -> Parsed:
    result = Parsed()
    for entry in _load(data, "poetry.lock")[1]:
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        kind = source.get("type") if isinstance(source, dict) else None
        # No source means PyPI; "legacy" is a private index serving PyPI packages.
        if kind in (None, "legacy"):
            _add(result, entry, _poetry_dev_only(entry))
        else:
            result.skipped.append(f"package {entry.get('name')!r:.60}: from {kind}, not a registry")
    return result
