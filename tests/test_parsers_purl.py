import pytest

from vuln_triage.parsers import Package
from vuln_triage.parsers.purl import to_package


@pytest.mark.parametrize(
    ("purl", "package"),
    [
        ("pkg:pypi/django@4.2.0", Package("PyPI", "django", "4.2.0")),
        ("pkg:pypi/Zope.Interface@6.0", Package("PyPI", "zope-interface", "6.0")),
        ("pkg:PyPI/requests@2.31.0?extension=whl#src", Package("PyPI", "requests", "2.31.0")),
        ("pkg:pypi/torch@2.1.0%2Bcpu", Package("PyPI", "torch", "2.1.0+cpu")),
        ("pkg:npm/lodash@4.17.20", Package("npm", "lodash", "4.17.20")),
        ("pkg:npm/%40babel/core@7.24.0", Package("npm", "@babel/core", "7.24.0")),
        ("pkg:npm/@babel/core@7.24.0", Package("npm", "@babel/core", "7.24.0")),  # unencoded, as some tools write it
        ("pkg://npm/ms@2.1.3", Package("npm", "ms", "2.1.3")),  # slashes after the scheme are ignored
        ("pkg:pypi/flask@3.0.0?repository_url=https://pypi.org/simple", Package("PyPI", "flask", "3.0.0")),
        ("pkg:npm/ms@2.1.3?repository_url=registry.npmjs.org", Package("npm", "ms", "2.1.3")),
    ],
)
def test_supported_purls_become_packages(purl: str, package: Package) -> None:
    assert to_package(purl) == package


@pytest.mark.parametrize(
    ("purl", "reason"),
    [
        ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven packages are not supported yet"),
        ("pkg:/", "is not a package URL"),
        ("pkg:pypi/django", "no version"),
        ("pkg:npm/@babel/core", "no version"),
        ("pkg:pypi/@4.2.0", "no package name"),
        ("https://pypi.org/project/django", "is not a package URL"),
        ("django==4.2.0", "is not a package URL"),
        ("", "is not a package URL"),
        ("pkg:pypi/internal-lib@1.0?repository_url=https://pypi.corp.example/simple", "not the public registry"),
        ("pkg:npm/x@1.0?repository_url=https%3A%2F%2Fnpm.corp.example", "from https://npm.corp.example, not"),
        ("pkg:pypi/x@1.0?repository_url=http://[broken", "not the public registry"),
    ],
)
def test_other_purls_give_a_reason(purl: str, reason: str) -> None:
    result = to_package(purl)
    assert isinstance(result, str)
    assert reason in result


def test_a_long_purl_is_cut_short_in_the_reason() -> None:
    result = to_package("pkg:cargo/" + "x" * 500 + "@1.0")
    assert isinstance(result, str)
    assert len(result) < 140
