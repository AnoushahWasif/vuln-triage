"""package-lock.json, lockfile versions 1 to 3.

Versions 2 and 3 list every installed package under "packages", keyed by its path in
node_modules. Version 1 (npm 6) nests them under "dependencies" instead.
"""

from typing import Any

from vuln_triage.parsers import Package, Parsed, ParseError, load_json

MARKER = "node_modules/"


def _registry_version(version: object) -> str | None:
    """A plain registry version, or None for a git URL, a tarball, a local path or an alias."""
    if not isinstance(version, str) or not version or any(c in version for c in ":/#"):
        return None
    return version


def _add(result: Parsed, name: str, entry: dict[str, Any], where: str) -> None:
    version = _registry_version(entry.get("version"))
    if version is None:
        result.skipped.append(f"{where}: {name} has no registry version ({entry.get('version')!r:.60})")
    else:
        # npm's "devOptional" also covers optional production packages, so it doesn't count.
        result.add(Package("npm", name, version), dev_only=entry.get("dev") is True)


def _from_packages(packages: dict[str, Any], result: Parsed) -> None:
    for path, entry in packages.items():
        if path == "" or not isinstance(entry, dict):
            continue  # "" is the project itself
        if entry.get("link"):
            continue  # a workspace symlink; its own folder has the real entry
        if MARKER not in path:
            continue  # a workspace folder, not something installed from the registry
        # An alias ("foo": "npm:bar@1.0") installs bar under the name foo; "name" says which.
        name = entry.get("name") or path.rsplit(MARKER, 1)[1]
        _add(result, str(name), entry, path)


def _from_dependencies(dependencies: dict[str, Any], result: Parsed) -> None:
    for name, entry in dependencies.items():
        if not isinstance(entry, dict):
            continue
        _add(result, name, entry, name)
        nested = entry.get("dependencies")
        if isinstance(nested, dict):
            _from_dependencies(nested, result)


def parse(data: bytes) -> Parsed:
    lock = load_json(data)
    if not isinstance(lock, dict) or "lockfileVersion" not in lock:
        raise ParseError("Not a package-lock.json (no lockfileVersion)")
    result = Parsed()
    packages = lock.get("packages")
    dependencies = lock.get("dependencies")
    if isinstance(packages, dict):
        _from_packages(packages, result)
    elif isinstance(dependencies, dict):
        _from_dependencies(dependencies, result)
    else:
        raise ParseError("package-lock.json lists no packages")
    return result
