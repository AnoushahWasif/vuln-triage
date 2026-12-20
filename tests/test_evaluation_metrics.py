from dataclasses import replace

from evaluation.metrics import compare, counts, note_results, reason_group, severity_order
from vuln_triage.notes import Note
from vuln_triage.parsers import Package
from vuln_triage.rank import Finding, Tier
from vuln_triage.sources.epss import Score
from vuln_triage.sources.kev import Entry

BASE = Finding(
    package=Package("npm", "a", "1.0.0"),
    ids=("GHSA-aaaa-aaaa-aaaa",),
    cves=("CVE-2024-0001",),
    summary="",
    severity="LOW",
    epss=Score("CVE-2024-0001", 0.001, 0.1, "2026-12-20"),
    kev=None,
    fixed="1.0.1",
    tier=Tier.POSSIBLE,
    reasons=(),
)


def finding(name: str, severity: str | None, tier: Tier, kev: bool = False) -> Finding:
    entry = Entry("CVE-2024-0001", "2025-01-01", False, "x") if kev else None
    return replace(
        BASE,
        package=Package("npm", name, "1.0.0"),
        ids=(f"GHSA-{name}{name}{name}{name}-aaaa-aaaa",),
        severity=severity,
        tier=tier,
        kev=entry,
    )


# In this tool's order: the KEV finding is low severity, the likely one moderate, then possible ones.
EXPLOITED_LOW = finding("e", "LOW", Tier.EXPLOITED, kev=True)
LIKELY_MODERATE = finding("l", "MODERATE", Tier.LIKELY)
POSSIBLE_CRITICAL = finding("p", "CRITICAL", Tier.POSSIBLE)
POSSIBLE_HIGH = finding("q", "HIGH", Tier.POSSIBLE)
NO_CVE_UNKNOWN = finding("n", None, Tier.NO_CVE)
OURS = [EXPLOITED_LOW, LIKELY_MODERATE, POSSIBLE_CRITICAL, POSSIBLE_HIGH, NO_CVE_UNKNOWN]


def test_severity_order_puts_unknown_severity_last_and_breaks_ties_by_name() -> None:
    tied = [finding("z", "HIGH", Tier.POSSIBLE), finding("b", "HIGH", Tier.POSSIBLE)]
    assert [f.package.name for f in severity_order([*OURS, *tied])] == ["p", "b", "q", "z", "l", "e", "n"]


def test_counts() -> None:
    result = counts([*OURS, replace(POSSIBLE_HIGH, ids=("GHSA-qqqq-qqqq-qqqx",))])
    assert result.findings == 6
    assert result.packages == 5  # two findings in package q
    assert result.by_tier == {"exploited": 1, "likely": 1, "possible": 3, "no_cve": 1}
    assert result.kev == 1
    assert result.critical_or_high == 3


def test_compare_with_urgent_findings_that_severity_sorts_down() -> None:
    result = compare(OURS)
    assert result.urgent == 2
    # By severity: p, q, l, e, n. The last urgent finding (e) is fourth.
    assert result.severity_depth == 4
    assert result.kev_places == (4,)
    assert result.top10_shared == 5  # fewer than ten findings, so every one is in both
    assert result.high_not_urgent == 2
    assert result.urgent_not_high == 2


def test_compare_top10_with_more_than_ten_findings() -> None:
    many = [finding(f"x{n:02}", "LOW", Tier.LIKELY) for n in range(10)]
    highs = [finding(f"h{n:02}", "HIGH", Tier.POSSIBLE) for n in range(10)]
    result = compare([*many, *highs])
    assert result.top10_shared == 0
    assert result.severity_depth == 20
    assert result.high_not_urgent == 10


def test_compare_with_nothing_urgent_or_nothing_at_all() -> None:
    assert compare([POSSIBLE_HIGH]).severity_depth == 0
    empty = compare([])
    assert (empty.urgent, empty.severity_depth, empty.kev_places, empty.top10_shared) == (0, 0, (), 0)
    assert counts([]).by_tier == {"exploited": 0, "likely": 0, "possible": 0, "no_cve": 0}


def test_reason_groups_hide_the_specific_id_or_version() -> None:
    assert reason_group("names version 2.0.1, which isn't in the advisory data") == (
        "names a version that isn't in the advisory data"
    )
    assert reason_group("names CVE-2020-1, which isn't one of this finding's ids") == (
        "names an id that isn't this finding's"
    )
    assert reason_group("contains markdown or markup") == "contains markdown or markup"


def test_note_results_count_only_notes_the_model_was_asked_for() -> None:
    notes = [
        Note("fine", "model"),
        Note("fine too", "model"),
        Note("t", "template", rejected="names version 9.9, which isn't in the advisory data"),
        Note("t", "template", rejected="names version 8.8, which isn't in the advisory data"),
        Note("t", "template", rejected="contains a link"),
        Note("t", "template"),  # notes were template-only for this one: not asked
    ]
    assert note_results(notes) == (
        5,
        2,
        {"names a version that isn't in the advisory data": 2, "contains a link": 1},
    )
    assert note_results([]) == (0, 0, {})
