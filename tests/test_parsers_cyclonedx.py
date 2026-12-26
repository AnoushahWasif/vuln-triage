import json
from typing import Any

import pytest

from vuln_triage.parsers import MAX_PACKAGES, Package, ParseError
from vuln_triage.parsers.cyclonedx import parse


def bom(*components: Any, **extra: Any) -> bytes:
    document = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": list(components), **extra}
    return json.dumps(document).encode()


def lib(name: str, version: str, purl: str | None = None, **extra: Any) -> dict[str, Any]:
    component = {"type": "library", "name": name, "version": version, **extra}
    if purl:
        component["purl"] = purl
    return component


def test_python_and_npm_components_by_package_url() -> None:
    result = parse(
        bom(
            lib("Django", "4.2.0", "pkg:pypi/django@4.2.0"),
            lib("core", "7.24.0", "pkg:npm/%40babel/core@7.24.0", group="@babel"),
            metadata={"component": {"type": "application", "name": "my-app", "purl": "pkg:pypi/my-app@1.0"}},
        )
    )
    assert result.packages == [Package("PyPI", "django", "4.2.0"), Package("npm", "@babel/core", "7.24.0")]
    assert result.skipped == []


def test_nested_components_are_read_in_document_order() -> None:
    inner = lib("b", "2.0", "pkg:npm/b@2.0", components=[lib("c", "3.0", "pkg:npm/c@3.0")])
    result = parse(bom(lib("a", "1.0", "pkg:npm/a@1.0", components=[inner]), lib("d", "4.0", "pkg:npm/d@4.0")))
    assert [p.name for p in result.packages] == ["a", "b", "c", "d"]


def test_a_component_listed_twice_is_one_package() -> None:
    result = parse(bom(lib("ms", "2.1.3", "pkg:npm/ms@2.1.3"), lib("ms", "2.1.3", "pkg:npm/ms@2.1.3")))
    assert result.packages == [Package("npm", "ms", "2.1.3")]


def test_the_package_url_wins_over_name_and_version_fields() -> None:
    result = parse(bom(lib("display name", "v-whatever", "pkg:pypi/requests@2.31.0")))
    assert result.packages == [Package("PyPI", "requests", "2.31.0")]


def test_components_that_cannot_be_checked_are_listed_with_a_reason() -> None:
    result = parse(
        bom(
            lib("log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
            lib("openssl", "3.0.2"),
            {"type": "file", "name": "README.md"},
            {"type": "library"},
            lib("internal", "1.0", "pkg:pypi/internal@1.0?repository_url=https://pypi.corp.example/simple"),
            {"type": "library", "name": "weird", "version": "1", "purl": 42},
            "not an object",
            lib("ok", "1.0", "pkg:npm/ok@1.0"),
        )
    )
    assert result.packages == [Package("npm", "ok", "1.0")]
    assert result.skipped == [
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1: maven packages are not supported yet",
        "component openssl@3.0.2: no package URL, so the ecosystem is unknown",
        "component README.md: no package URL, so the ecosystem is unknown",
        "a component with no name: no package URL, so the ecosystem is unknown",
        "pkg:pypi/internal@1.0?repository_url=https://pypi.corp.example/simple: from https://pypi.corp.example/simple,"
        " not the public registry",
        "component weird@1: no package URL, so the ecosystem is unknown",
        "a component that is not an object ('not an object')",
    ]


def test_an_sbom_with_no_components_is_empty_not_an_error() -> None:
    assert parse(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6"}).encode()).packages == []


def test_too_many_components_is_refused() -> None:
    components = [lib(f"p{i}", "1.0", f"pkg:npm/p{i}@1.0") for i in range(MAX_PACKAGES + 1)]
    with pytest.raises(ParseError, match="More than"):
        parse(bom(*components))


def test_deeply_nested_components_are_refused_before_walking() -> None:
    component: dict[str, Any] = lib("leaf", "1.0", "pkg:npm/leaf@1.0")
    for _ in range(40):
        component = lib("x", "1.0", "pkg:npm/x@1.0", components=[component])
    with pytest.raises(ParseError, match="levels deep"):
        parse(bom(component))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b'<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"/>', "CycloneDX XML is not supported"),
        (b"\xef\xbb\xbf\n  <bom/>", "XML is not supported"),
        (json.dumps({"spdxVersion": "SPDX-2.3", "packages": []}).encode(), "Not a CycloneDX SBOM"),
        (json.dumps({"bomFormat": "SPDX", "components": []}).encode(), "Not a CycloneDX SBOM"),
        (b"[]", "Not a CycloneDX SBOM"),
        (json.dumps({"bomFormat": "CycloneDX", "components": {"a": 1}}).encode(), "components is not a list"),
        (b'{"bomFormat": "CycloneDX",', "Not valid JSON"),
    ],
)
def test_files_that_are_not_cyclonedx_json_are_refused(data: bytes, message: str) -> None:
    with pytest.raises(ParseError, match=message):
        parse(data)


@pytest.mark.parametrize(
    ("extra", "dev_only"),
    [
        ({"properties": [{"name": "cdx:npm:package:development", "value": "true"}]}, True),
        ({"properties": [{"name": "cdx:npm:package:development", "value": "false"}]}, False),
        ({"properties": ["odd", {"name": "other", "value": "true"}]}, False),
        ({"properties": "odd"}, False),
        ({"scope": "excluded"}, True),
        ({"scope": "optional"}, False),
        ({}, False),
    ],
)
def test_development_components(extra: dict[str, object], dev_only: bool) -> None:
    component = {"name": "a", "purl": "pkg:npm/a@1.0.0", **extra}
    bom = {"bomFormat": "CycloneDX", "components": [component]}
    assert bool(parse(json.dumps(bom).encode()).dev_only) is dev_only
