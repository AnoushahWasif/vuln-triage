import json
from typing import Any

import pytest

from vuln_triage.parsers import MAX_PACKAGES, Package, ParseError
from vuln_triage.parsers.spdx import parse


def doc(*packages: Any, **extra: Any) -> bytes:
    document = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": list(packages), **extra}
    return json.dumps(document).encode()


def pkg(
    spdx_id: str, name: str, version: str, purl: str | None = None, category: str = "PACKAGE-MANAGER"
) -> dict[str, Any]:
    package: dict[str, Any] = {
        "SPDXID": spdx_id,
        "name": name,
        "versionInfo": version,
        "downloadLocation": "NOASSERTION",
    }
    if purl:
        package["externalRefs"] = [
            {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x:x:1:*"},
            {"referenceCategory": category, "referenceType": "purl", "referenceLocator": purl},
        ]
    return package


def test_packages_by_purl_reference() -> None:
    result = parse(
        doc(
            pkg("SPDXRef-1", "Django", "4.2.0", "pkg:pypi/django@4.2.0"),
            pkg("SPDXRef-2", "@babel/core", "7.24.0", "pkg:npm/%40babel/core@7.24.0", category="PACKAGE_MANAGER"),
        )
    )
    assert result.packages == [Package("PyPI", "django", "4.2.0"), Package("npm", "@babel/core", "7.24.0")]
    assert result.skipped == []


def test_github_dependency_graph_export() -> None:
    # The shape GitHub's "Export SBOM" gives: the repository itself is described, with a pkg:github purl.
    result = parse(
        doc(
            pkg("SPDXRef-github-me-app-main", "com.github.me/app", "main", "pkg:github/me/app@main"),
            pkg("SPDXRef-npm-lodash-4.17.20", "npm:lodash", "4.17.20", "pkg:npm/lodash@4.17.20"),
            documentDescribes=["SPDXRef-github-me-app-main"],
            relationships=[
                {
                    "spdxElementId": "SPDXRef-github-me-app-main",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-npm-lodash-4.17.20",
                }
            ],
        )
    )
    assert result.packages == [Package("npm", "lodash", "4.17.20")]
    assert result.skipped == []


def test_a_described_root_with_no_purl_is_left_out_quietly() -> None:
    # Syft scanning a folder describes it as a package with no purl at all.
    result = parse(
        doc(
            pkg("SPDXRef-DocumentRoot-Directory-.", ".", ""),
            pkg("SPDXRef-Package-python-flask", "flask", "3.0.0", "pkg:pypi/flask@3.0.0"),
            relationships=[
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-DocumentRoot-Directory-.",
                }
            ],
        )
    )
    assert result.packages == [Package("PyPI", "flask", "3.0.0")]
    assert result.skipped == []


def test_a_described_package_with_a_usable_purl_is_still_checked() -> None:
    result = parse(doc(pkg("SPDXRef-app", "app", "1.0", "pkg:pypi/app@1.0"), documentDescribes=["SPDXRef-app"]))
    assert result.packages == [Package("PyPI", "app", "1.0")]


def test_packages_that_cannot_be_checked_are_listed_with_a_reason() -> None:
    result = parse(
        doc(
            pkg("SPDXRef-1", "openssl", "3.0.2-0ubuntu1", "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?arch=amd64"),
            pkg("SPDXRef-2", "musl", "1.2.4"),
            {"SPDXID": "SPDXRef-3"},
            {"SPDXID": "SPDXRef-4", "name": "bad-refs", "externalRefs": "pkg:npm/x@1"},
            {"name": "empty-locator", "externalRefs": [{"referenceType": "purl", "referenceLocator": ""}]},
            ["not", "an", "object"],
        )
    )
    assert result.packages == []
    assert result.skipped == [
        "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?arch=amd64: deb packages are not supported yet",
        "package musl@1.2.4: no package URL, so the ecosystem is unknown",
        "package SPDXRef-3: no package URL, so the ecosystem is unknown",
        "package bad-refs: no package URL, so the ecosystem is unknown",
        "package empty-locator: no package URL, so the ecosystem is unknown",
        "a package that is not an object (['not', 'an', 'object'])",
    ]


def test_broken_describes_fields_are_ignored_not_fatal() -> None:
    result = parse(doc(pkg("SPDXRef-1", "musl", "1.2.4"), documentDescribes="SPDXRef-1", relationships={"a": 1}))
    assert result.skipped == ["package musl@1.2.4: no package URL, so the ecosystem is unknown"]


def test_spdx_2_2_and_a_document_with_no_packages() -> None:
    assert parse(json.dumps({"spdxVersion": "SPDX-2.2", "files": []}).encode()).packages == []


def test_too_many_packages_is_refused() -> None:
    packages = [pkg(f"SPDXRef-{i}", f"p{i}", "1.0", f"pkg:npm/p{i}@1.0") for i in range(MAX_PACKAGES + 1)]
    with pytest.raises(ParseError, match="More than"):
        parse(doc(*packages))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n", "SPDX tag-value is not supported"),
        (b'<?xml version="1.0"?><rdf:RDF/>', "SPDX XML is not supported"),
        (json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}).encode(), "SPDX 3"),
        (json.dumps({"spdxVersion": "SPDX-3.0", "packages": []}).encode(), "not 'SPDX-3.0'"),
        (json.dumps({"spdxVersion": 2.3}).encode(), "not 2.3"),
        (json.dumps({"bomFormat": "CycloneDX", "components": []}).encode(), "no spdxVersion"),
        (b'"SPDX-2.3"', "no spdxVersion"),
        (json.dumps({"spdxVersion": "SPDX-2.3", "packages": {}}).encode(), "packages is not a list"),
        (b'{"spdxVersion": "SPDX-2.3", "packages": [', "Not valid JSON"),
    ],
)
def test_files_that_are_not_spdx_2_json_are_refused(data: bytes, message: str) -> None:
    with pytest.raises(ParseError, match=message):
        parse(data)
