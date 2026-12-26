"""CycloneDX JSON SBOMs, any spec version.

Each component's package URL says its ecosystem, name and version. Components can hold their own
"components", so the walk uses a stack instead of recursion. metadata.component is the project
itself and is left out, the same as the "" entry of a package-lock.json.
"""

from typing import Any

from vuln_triage.parsers import Package, Parsed, ParseError, load_sbom_json
from vuln_triage.parsers.purl import to_package

NPM_DEV = "cdx:npm:package:development"  # set by CycloneDX's own npm tool


def _label(component: dict[str, Any]) -> str:
    name, version = component.get("name"), component.get("version")
    if not isinstance(name, str) or not name:
        return "a component with no name"
    return f"component {name}@{version}" if isinstance(version, str) and version else f"component {name}"


def _dev_only(component: dict[str, Any]) -> bool:
    if component.get("scope") == "excluded":  # the spec's value for test and other non-runtime use
        return True
    properties = component.get("properties")
    return isinstance(properties, list) and any(
        isinstance(p, dict) and p.get("name") == NPM_DEV and p.get("value") == "true" for p in properties
    )


def parse(data: bytes) -> Parsed:
    bom = load_sbom_json(data, "CycloneDX")
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ParseError("Not a CycloneDX SBOM (no bomFormat)")
    components = bom.get("components", [])
    if not isinstance(components, list):
        raise ParseError("CycloneDX components is not a list")

    result = Parsed()
    stack = components[::-1]
    while stack:
        component = stack.pop()
        if not isinstance(component, dict):
            result.skipped.append(f"a component that is not an object ({component!r:.40})")
            continue
        nested = component.get("components")
        if isinstance(nested, list):
            stack.extend(nested[::-1])
        purl = component.get("purl")
        if not isinstance(purl, str) or not purl:
            result.skipped.append(f"{_label(component):.80}: no package URL, so the ecosystem is unknown")
            continue
        package = to_package(purl)
        if isinstance(package, Package):
            result.add(package, dev_only=_dev_only(component))
        else:
            result.skipped.append(package)
    return result
