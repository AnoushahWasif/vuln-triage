from itertools import pairwise

import pytest

from vuln_triage.versions import MAX_LENGTH, VersionError, first_clear, is_affected, sort_key

# The order from semver.org section 11, plus number-vs-text cases.
SEMVER_ORDER = [
    "0.9.0",
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "1.0.1",
    "1.2.0",
    "1.10.0",
    "2.0.0",
    "10.0.0",
]

PEP440_ORDER = [
    "1.0.dev0",
    "1.0a1",
    "1.0b2",
    "1.0rc1",
    "1.0",
    "1.0.post1",
    "1.0.1",
    "1.9",
    "1.10",
    "2!0.1",  # an epoch beats any version without one
]


@pytest.mark.parametrize(("ecosystem", "order"), [("npm", SEMVER_ORDER), ("PyPI", PEP440_ORDER)])
def test_order(ecosystem: str, order: list[str]) -> None:
    keys = [sort_key(ecosystem, v) for v in order]
    for lower, higher in pairwise(keys):
        assert lower < higher
        assert higher > lower


def test_semver_build_metadata_is_ignored() -> None:
    assert not sort_key("npm", "1.0.0+build.5") < sort_key("npm", "1.0.0")
    assert not sort_key("npm", "1.0.0") < sort_key("npm", "1.0.0+build.5")


def test_numeric_prerelease_identifier_sorts_before_text() -> None:
    assert sort_key("npm", "1.0.0-1") < sort_key("npm", "1.0.0-a")
    assert sort_key("npm", "1.0.0-9") < sort_key("npm", "1.0.0-10")


def test_pep440_equal_spellings() -> None:
    assert not sort_key("PyPI", "2.0") < sort_key("PyPI", "2.0.0")
    assert not sort_key("PyPI", "2.0.0") < sort_key("PyPI", "2.0")


@pytest.mark.parametrize(
    "version",
    ["1.0", "1", "v1.0.0", "01.0.0", "1.0.0-01", "1.0.0-", "1.0.0+", "1.0.0 ", "1.٣.0", "", "latest", "^1.0.0"],
)
def test_not_semver(version: str) -> None:
    with pytest.raises(VersionError, match="isn't a semver version"):
        sort_key("npm", version)


@pytest.mark.parametrize("version", ["", "latest", "1.0-foo-bar", "==1.0", "1.0;rm"])
def test_not_pep440(version: str) -> None:
    with pytest.raises(VersionError, match="isn't a PEP 440 version"):
        sort_key("PyPI", version)


@pytest.mark.parametrize("ecosystem", ["npm", "PyPI"])
def test_overlong_version(ecosystem: str) -> None:
    with pytest.raises(VersionError):
        sort_key(ecosystem, "1.0.0-" + "a" * MAX_LENGTH)


def test_unknown_ecosystem() -> None:
    with pytest.raises(VersionError, match="no version order for Maven"):
        sort_key("Maven", "1.0")


# is_affected


def fixed_at(*versions: str) -> tuple[tuple[str, str], ...]:
    return (("introduced", "0"), *(("fixed", v) for v in versions))


@pytest.mark.parametrize(
    ("version", "affected"),
    [("0.1.0", True), ("1.0.4", True), ("1.0.5", False), ("1.9.9", False), ("2.0.0", True), ("2.0.3", False)],
)
def test_two_release_lines(version: str, affected: bool) -> None:
    events = (("introduced", "0"), ("fixed", "1.0.5"), ("introduced", "2.0.0"), ("fixed", "2.0.3"))
    assert is_affected("npm", events, version) is affected


@pytest.mark.parametrize(("version", "affected"), [("0.9", False), ("1.0", True), ("1.9", True), ("1.9.1", False)])
def test_last_affected_is_included_and_nothing_after(version: str, affected: bool) -> None:
    events = (("introduced", "1.0"), ("last_affected", "1.9"))
    assert is_affected("PyPI", events, version) is affected


def test_events_in_any_order() -> None:
    events = (("fixed", "2.0.3"), ("introduced", "2.0.0"), ("fixed", "1.0.5"), ("introduced", "0"))
    assert is_affected("npm", events, "2.0.1") is True
    assert is_affected("npm", events, "1.5.0") is False


def test_limit_and_unreadable_events_are_ignored() -> None:
    events = (("introduced", "0"), ("limit", "1.0.0"), ("fixed", "not-a-version"), ("fixed", "3.0.0"))
    assert is_affected("npm", events, "2.0.0") is True


def test_no_events_means_not_affected() -> None:
    assert is_affected("npm", (), "1.0.0") is False


# first_clear


def test_smallest_fix_above_installed() -> None:
    assert first_clear("npm", "4.17.15", [fixed_at("4.17.21", "4.17.19", "3.0.0")]) == "4.17.19"


def test_compares_numbers_not_text() -> None:
    assert first_clear("PyPI", "2.9", [fixed_at("2.11.3", "2.10.1")]) == "2.10.1"


def test_fix_equal_to_installed_doesnt_count() -> None:
    assert first_clear("PyPI", "2.11.3", [fixed_at("2.11.3")]) is None


def test_no_fixed_versions() -> None:
    assert first_clear("npm", "1.0.0", [(("introduced", "0"),)]) is None
    assert first_clear("npm", "1.0.0", []) is None


def test_fix_can_be_a_prerelease() -> None:
    assert first_clear("npm", "1.0.0-alpha", [fixed_at("1.0.0-beta", "1.0.0")]) == "1.0.0-beta"


def test_unreadable_fixed_values_are_skipped() -> None:
    assert first_clear("npm", "1.0.0", [fixed_at("not-a-version", "1.2.0", "1.1")]) == "1.2.0"


def test_original_spelling_is_kept() -> None:
    assert first_clear("PyPI", "1.0", [fixed_at("2.0.0")]) == "2.0.0"


def test_unreadable_installed_version_is_an_error() -> None:
    with pytest.raises(VersionError):
        first_clear("npm", "latest", [fixed_at("1.0.0")])


def test_a_fix_inside_another_ranges_later_line_is_passed_over() -> None:
    a = (("introduced", "0"), ("fixed", "1.0.5"), ("introduced", "2.0.0"), ("fixed", "2.0.3"))
    b = fixed_at("2.0.1")
    # The largest of each one's smallest fix would be 2.0.1, which a still covers.
    assert first_clear("npm", "1.0.0", [a, b]) == "2.0.3"


def test_no_version_clears_every_range() -> None:
    a = (("introduced", "0"), ("fixed", "1.0.5"), ("introduced", "1.0.6"))
    b = fixed_at("1.0.6")
    assert first_clear("npm", "1.0.0", [a, b]) is None
