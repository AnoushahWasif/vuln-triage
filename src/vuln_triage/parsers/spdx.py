"""SPDX 2.2 and 2.3 JSON documents, as written by GitHub's dependency graph export, Syft and Trivy.

A package's ecosystem comes from its purl external reference. The packages the document
"describes" are the project or image itself: they are kept if they have a usable purl and left
out quietly if not, so a repository or a container image doesn't show up as a skipped package.
"""

from typing import Any

from vuln_triage.parsers import Package, Parsed, ParseError, load_sbom_json
from vuln_triage.parsers.purl import to_package


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _described(document: dict[str, Any]) -> set[str]:
    ids = {i for i in _list(document.get("documentDescribes")) if isinstance(i, str)}
    for relation in _list(document.get("relationships")):
        if isinstance(relation, dict) and relation.get("relationshipType") == "DESCRIBES":
            ids.add(str(relation.get("relatedSpdxElement")))
    return ids


def _purl(package: dict[str, Any]) -> str | None:
    for ref in _list(package.get("externalRefs")):
        if isinstance(ref, dict) and ref.get("referenceType") == "purl":
            locator = ref.get("referenceLocator")
            if isinstance(locator, str) and locator:
                return locator
    return None


def _label(package: dict[str, Any]) -> str:
    name, version = package.get("name"), package.get("versionInfo")
    if not isinstance(name, str) or not name:
        return f"package {package.get('SPDXID', 'with no name')}"
    return f"package {name}@{version}" if isinstance(version, str) and version else f"package {name}"


def _load(data: bytes) -> dict[str, Any]:
    if data.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"SPDXVersion:"):
        raise ParseError("SPDX tag-value is not supported, only JSON")
    document = load_sbom_json(data, "SPDX")
    if not isinstance(document, dict):
        raise ParseError("Not an SPDX document (no spdxVersion)")
    version = document.get("spdxVersion")
    if version is None and "@context" in document:
        raise ParseError("SPDX 3 is not supported yet, only SPDX 2.2 and 2.3")
    if version is None:
        raise ParseError("Not an SPDX document (no spdxVersion)")
    if not isinstance(version, str) or not version.startswith("SPDX-2."):
        raise ParseError(f"Only SPDX 2.2 and 2.3 are supported, not {version!r:.30}")
    return document


def parse(data: bytes) -> Parsed:
    document = _load(data)
    packages = document.get("packages", [])
    if not isinstance(packages, list):
        raise ParseError("SPDX packages is not a list")

    described = _described(document)
    result = Parsed()
    for package in packages:
        if not isinstance(package, dict):
            result.skipped.append(f"a package that is not an object ({package!r:.40})")
            continue
        purl = _purl(package)
        found = to_package(purl) if purl else f"{_label(package):.80}: no package URL, so the ecosystem is unknown"
        if isinstance(found, Package):
            result.add(found)
        elif package.get("SPDXID") not in described:
            result.skipped.append(found)
    return result
