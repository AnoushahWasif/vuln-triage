import json
from pathlib import Path

import pytest

from vuln_triage.enrich import Enrichment, Signals
from vuln_triage.parsers import Package
from vuln_triage.rank import LIKELY_PERCENTILE, Tier, rank
from vuln_triage.sources.epss import Score
from vuln_triage.sources.kev import Entry
from vuln_triage.sources.osv import Affected, Vuln, parse_record

DATA = Path(__file__).parent / "data"
JINJA2 = Package("PyPI", "jinja2", "2.11.2")
LODASH = Package("npm", "lodash", "4.17.15")
LIB = Package("npm", "lib", "1.0.0")
OTHER = Package("npm", "other", "1.0.0")


def recorded(vuln_id: str) -> Vuln:
    data = json.loads((DATA / "osv" / f"{vuln_id}.json").read_text(encoding="utf-8"))
    return parse_record(data, vuln_id)


def recorded_scores() -> dict[str, Score]:
    rows = json.loads((DATA / "epss" / "scores.json").read_text(encoding="utf-8"))["data"]
    return {r["cve"]: Score(r["cve"], float(r["epss"]), float(r["percentile"]), r["date"]) for r in rows}


def vuln(
    vuln_id: str,
    *aliases: str,
    fixed: tuple[str, ...] = ("2.0.0",),
    severity: str | None = "HIGH",
    package: Package = LIB,
    withdrawn: bool = False,
) -> Vuln:
    events = (("introduced", "0"), *(("fixed", f) for f in fixed))
    affected = (Affected(package.ecosystem, package.name, events),)
    return Vuln(vuln_id, "2026-01-01T00:00:00Z", aliases, f"summary of {vuln_id}", severity, (), affected, withdrawn)


def score(cve: str, percentile: float, epss: float = 0.1) -> Score:
    return Score(cve, epss, percentile, "2026-12-18")


def kev_entry(cve: str, added: str = "2021-12-10", ransomware: bool = False) -> Entry:
    return Entry(cve, added, ransomware, "name")


def enrichment(
    *records: Vuln, scores: dict[str, Score] | None = None, kev: dict[str, Entry] | None = None
) -> Enrichment:
    """Signals as enrich() would build them from these records."""
    scores, kev = scores or {}, kev or {}
    result = Enrichment()
    for r in records:
        cves = r.cves
        found = [scores[c] for c in cves if c in scores]
        listed = [kev[c] for c in cves if c in kev]
        result.signals[r.id] = Signals(
            cves,
            max(found, key=lambda s: s.epss, default=None),
            min(listed, key=lambda e: e.added, default=None),
        )
    return result


def test_recorded_jinja2_and_lodash() -> None:
    jinja = [recorded("GHSA-h75v-3vvj-5mfj"), recorded("PYSEC-2021-66")]
    lodash = [recorded("GHSA-35jh-r3h4-6jhm")]
    result = rank({JINJA2: jinja, LODASH: lodash}, enrichment(*jinja, *lodash, scores=recorded_scores()))
    assert [(f.id, f.tier) for f in result.findings] == [
        ("GHSA-35jh-r3h4-6jhm", Tier.LIKELY),  # EPSS 0.21, 97.6th percentile
        ("PYSEC-2021-66", Tier.LIKELY),  # EPSS 0.04, 90.1th percentile
        ("GHSA-h75v-3vvj-5mfj", Tier.POSSIBLE),  # EPSS 0.01, 64th percentile
    ]
    assert result.findings[0].reasons == ("EPSS 0.21, top 3%", "severity high")
    assert result.findings[0].fixed == "4.17.21"
    # One upgrade clears both jinja2 findings: 2.11.3 fixes one, 3.1.4 the other.
    assert [(u.package.name, u.to, u.unfixed) for u in result.upgrades] == [
        ("lodash", "4.17.21", ()),
        ("jinja2", "3.1.4", ()),
    ]


def test_copies_of_one_problem_are_merged() -> None:
    ghsa = vuln("GHSA-aaaa-bbbb-cccc", "CVE-2024-1", "PYSEC-2024-1", fixed=("1.5.0",))
    pysec = vuln("PYSEC-2024-1", "CVE-2024-1", "GHSA-aaaa-bbbb-cccc", fixed=("1.6.0",), severity=None)
    result = rank({LIB: [pysec, ghsa]}, enrichment(ghsa, pysec))
    (finding,) = result.findings
    assert finding.ids == ("GHSA-aaaa-bbbb-cccc", "PYSEC-2024-1")
    assert finding.cves == ("CVE-2024-1",)
    assert finding.severity == "HIGH"
    assert finding.summary == "summary of GHSA-aaaa-bbbb-cccc"
    # The copies disagree; the later fix clears both.
    assert finding.fixed == "1.6.0"


def test_merging_follows_chains_of_aliases() -> None:
    # a and c share nothing until b, which shares an alias with each, arrives last.
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    c = vuln("GHSA-cccc-cccc-cccc", "CVE-2024-2")
    b = vuln("PYSEC-2024-9", "CVE-2024-1", "CVE-2024-2")
    (finding,) = rank({LIB: [a, c, b]}, enrichment(a, b, c)).findings
    assert finding.ids == ("GHSA-aaaa-aaaa-aaaa", "GHSA-cccc-cccc-cccc", "PYSEC-2024-9")
    assert finding.cves == ("CVE-2024-1", "CVE-2024-2")


def test_unrelated_records_stay_apart() -> None:
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    b = vuln("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2")
    assert len(rank({LIB: [a, b]}, enrichment(a, b)).findings) == 2


def test_one_record_in_two_packages_is_two_findings() -> None:
    shared = Vuln(
        "GHSA-aaaa-aaaa-aaaa",
        "2026-01-01T00:00:00Z",
        ("CVE-2024-1",),
        "",
        "HIGH",
        (),
        (Affected("npm", "lib", (("fixed", "2.0.0"),)), Affected("npm", "other", (("fixed", "1.2.0"),))),
        False,
    )
    result = rank({LIB: [shared], OTHER: [shared]}, enrichment(shared))
    assert sorted((f.package.name, f.fixed) for f in result.findings) == [("lib", "2.0.0"), ("other", "1.2.0")]


# Tiers


def test_kev_is_exploited_now_whatever_the_epss() -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    signals = enrichment(
        v, scores={"CVE-2024-1": score("CVE-2024-1", 0.1)}, kev={"CVE-2024-1": kev_entry("CVE-2024-1")}
    )
    (finding,) = rank({LIB: [v]}, signals).findings
    assert finding.tier == Tier.EXPLOITED
    assert finding.reasons[0] == "on KEV since 2021-12-10"


def test_ransomware_use_is_said() -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    signals = enrichment(v, kev={"CVE-2024-1": kev_entry("CVE-2024-1", ransomware=True)})
    assert rank({LIB: [v]}, signals).findings[0].reasons[0] == "on KEV since 2021-12-10, used in ransomware"


@pytest.mark.parametrize(
    ("percentile", "tier"),
    [(LIKELY_PERCENTILE, Tier.LIKELY), (0.95, Tier.LIKELY), (LIKELY_PERCENTILE - 0.0001, Tier.POSSIBLE)],
)
def test_likely_from_the_90th_percentile(percentile: float, tier: Tier) -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", severity="LOW")
    signals = enrichment(v, scores={"CVE-2024-1": score("CVE-2024-1", percentile)})
    assert rank({LIB: [v]}, signals).findings[0].tier == tier


def test_critical_with_a_fix_is_likely() -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", severity="CRITICAL")
    (finding,) = rank({LIB: [v]}, enrichment(v)).findings
    assert finding.tier == Tier.LIKELY
    assert "severity critical, with a fix" in finding.reasons


def test_critical_without_a_fix_is_possible() -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", severity="CRITICAL", fixed=())
    (finding,) = rank({LIB: [v]}, enrichment(v)).findings
    assert finding.tier == Tier.POSSIBLE
    assert finding.fixed is None
    assert "severity critical" in finding.reasons


def test_no_cve_is_its_own_tier_even_when_critical() -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", severity="CRITICAL")
    (finding,) = rank({LIB: [v]}, enrichment(v)).findings
    assert finding.tier == Tier.NO_CVE
    assert finding.reasons == ("no CVE id, so no EPSS or KEV data", "severity critical")


def test_no_cve_and_no_severity() -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", severity=None)
    assert rank({LIB: [v]}, enrichment(v)).findings[0].reasons == ("no CVE id, so no EPSS or KEV data",)


def test_tier_labels() -> None:
    assert [t.label for t in Tier] == ["Exploited now", "Likely", "Possible", "No CVE"]


# Reasons for missing data


def test_kev_not_checked_is_said() -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    signals = enrichment(v)
    signals.kev_checked = False
    result = rank({LIB: [v]}, signals)
    assert result.kev_checked is False
    assert result.findings[0].reasons[0] == "KEV not checked"


def test_epss_not_fetched_vs_no_score() -> None:
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    b = vuln("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2")
    signals = enrichment(a, b)
    signals.epss_missing = ["CVE-2024-1"]
    reasons = {f.id: f.reasons for f in rank({LIB: [a, b]}, signals).findings}
    assert "EPSS not fetched" in reasons[a.id]
    assert "no EPSS score yet" in reasons[b.id]


@pytest.mark.parametrize(
    ("epss", "percentile", "text"),
    [
        (0.20608, 0.97636, "EPSS 0.21, top 3%"),
        (0.5, 0.99, "EPSS 0.50, top 1%"),
        (0.99999, 1.0, "EPSS 1.00, top 1%"),
        (0.003, 0.25, "EPSS under 0.01, top 75%"),
        (0.0, 0.0, "EPSS under 0.01, top 100%"),
    ],
)
def test_epss_text(epss: float, percentile: float, text: str) -> None:
    v = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    signals = enrichment(v, scores={"CVE-2024-1": score("CVE-2024-1", percentile, epss)})
    assert text in rank({LIB: [v]}, signals).findings[0].reasons


# Order


def test_order_inside_tiers() -> None:
    high_epss = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", severity="LOW")
    low_epss = vuln("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2", severity="CRITICAL", fixed=())
    no_epss_high = vuln("GHSA-cccc-cccc-cccc", "CVE-2024-3", severity="HIGH")
    no_epss_low = vuln("GHSA-dddd-dddd-dddd", "CVE-2024-4", severity="LOW")
    no_cve_critical = vuln("GHSA-eeee-eeee-eeee", severity="CRITICAL")
    no_cve_none = vuln("GHSA-ffff-ffff-ffff", severity=None)
    records = [no_cve_none, no_epss_low, low_epss, no_cve_critical, no_epss_high, high_epss]
    scores = {"CVE-2024-1": score("CVE-2024-1", 0.5, 0.3), "CVE-2024-2": score("CVE-2024-2", 0.4, 0.1)}
    result = rank({LIB: records}, enrichment(*records, scores=scores))
    assert [f.id for f in result.findings] == [
        high_epss.id,
        low_epss.id,
        no_epss_high.id,
        no_epss_low.id,
        no_cve_critical.id,
        no_cve_none.id,
    ]


def test_ties_are_broken_by_package_then_id() -> None:
    a = vuln("GHSA-bbbb-bbbb-bbbb", "CVE-2024-1", package=OTHER)
    b = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-2", package=OTHER)
    c = vuln("GHSA-cccc-cccc-cccc", "CVE-2024-3")
    result = rank({OTHER: [a, b], LIB: [c]}, enrichment(a, b, c))
    assert [f.id for f in result.findings] == [c.id, b.id, a.id]


# Upgrades


def test_upgrade_clears_every_fixable_finding_and_names_the_rest() -> None:
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", fixed=("1.2.0",))
    b = vuln("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2", fixed=("1.10.0",))
    c = vuln("GHSA-cccc-cccc-cccc", "CVE-2024-3", fixed=())
    (upgrade,) = rank({LIB: [a, b, c]}, enrichment(a, b, c)).upgrades
    assert upgrade.to == "1.10.0"  # by version order, not text order
    assert upgrade.unfixed == (c.id,)
    assert upgrade.problem is None


def test_nothing_fixable_means_no_upgrade() -> None:
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", fixed=())
    (upgrade,) = rank({LIB: [a]}, enrichment(a)).upgrades
    assert (upgrade.to, upgrade.unfixed) == (None, (a.id,))


def test_fix_is_the_smallest_above_the_installed_version() -> None:
    # Two release lines fixed separately; 1.0.0 needs the 1.x fix, not 2.x.
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", fixed=("2.0.1", "1.0.5", "0.9.9"))
    assert rank({LIB: [a]}, enrichment(a)).findings[0].fixed == "1.0.5"


def test_fixes_listed_for_other_packages_in_the_record_are_ignored() -> None:
    (finding,) = rank({LODASH: [recorded("GHSA-35jh-r3h4-6jhm")]}, enrichment(recorded("GHSA-35jh-r3h4-6jhm"))).findings
    # The record also lists lodash-es and a RubyGems package; only lodash's range counts.
    assert finding.fixed == "4.17.21"


def lines(vuln_id: str, cve: str, events: tuple[tuple[str, str], ...]) -> Vuln:
    affected = (Affected("npm", "lib", events),)
    return Vuln(vuln_id, "2026-01-01T00:00:00Z", (cve,), "", "HIGH", (), affected, False)


def test_upgrade_skips_a_version_another_advisory_still_covers() -> None:
    a = lines(
        "GHSA-aaaa-aaaa-aaaa",
        "CVE-2024-1",
        (("introduced", "0"), ("fixed", "1.0.5"), ("introduced", "2.0.0"), ("fixed", "2.0.3")),
    )
    b = lines("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2", (("introduced", "0"), ("fixed", "2.0.1")))
    result = rank({LIB: [a, b]}, enrichment(a, b))
    assert {f.id: f.fixed for f in result.findings} == {a.id: "1.0.5", b.id: "2.0.1"}
    assert result.upgrades[0].to == "2.0.3"


def test_no_single_version_clears_every_advisory() -> None:
    a = lines("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", (("introduced", "0"), ("fixed", "1.0.5"), ("introduced", "1.0.6")))
    b = lines("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2", (("introduced", "0"), ("fixed", "1.0.6")))
    (upgrade,) = rank({LIB: [a, b]}, enrichment(a, b)).upgrades
    assert upgrade.to is None
    assert upgrade.unfixed == ()
    assert upgrade.problem == "no single fixed version clears every advisory; upgrade in steps or check each one"


def test_installed_version_that_cant_be_compared() -> None:
    odd = Package("npm", "lib", "latest")
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", package=odd)
    result = rank({odd: [a]}, enrichment(a))
    assert result.findings[0].fixed is None
    (upgrade,) = result.upgrades
    assert upgrade.to is None
    assert upgrade.unfixed == (a.id,)
    assert upgrade.problem == "version 'latest' can't be compared, so no upgrade is suggested"


def test_upgrades_follow_the_findings_order() -> None:
    low = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    exploited = vuln("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2", package=OTHER)
    result = rank(
        {LIB: [low], OTHER: [exploited]}, enrichment(low, exploited, kev={"CVE-2024-2": kev_entry("CVE-2024-2")})
    )
    assert [u.package for u in result.upgrades] == [OTHER, LIB]


# Withdrawn and empty


def test_withdrawn_records_are_listed_not_ranked() -> None:
    gone = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", withdrawn=True)
    kept = vuln("GHSA-bbbb-bbbb-bbbb", "CVE-2024-2")
    result = rank({LIB: [gone, kept]}, enrichment(gone, kept))
    assert [f.id for f in result.findings] == [kept.id]
    assert result.withdrawn == [(LIB, gone.id)]


def test_package_with_only_withdrawn_records_gets_no_upgrade() -> None:
    gone = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1", withdrawn=True)
    result = rank({LIB: [gone]}, enrichment(gone))
    assert result.findings == []
    assert result.upgrades == []


def test_clean_packages_and_no_packages() -> None:
    assert rank({LIB: []}, Enrichment()).findings == []
    assert rank({}, Enrichment()).upgrades == []


def test_record_missing_from_the_enrichment_is_a_bug_not_a_low_rank() -> None:
    a = vuln("GHSA-aaaa-aaaa-aaaa", "CVE-2024-1")
    with pytest.raises(KeyError):
        rank({LIB: [a]}, Enrichment())


def test_dev_only_goes_after_production_inside_its_tier_but_never_leaves_it() -> None:
    tool = Package("npm", "tool", "1.0.0")
    exploited = vuln("GHSA-1", "CVE-2024-0001", package=tool)
    likely_dev = vuln("GHSA-2", "CVE-2024-0002", package=tool)
    likely_prod = vuln("GHSA-3", "CVE-2024-0003")
    possible = vuln("GHSA-4", "CVE-2024-0004")
    records = (exploited, likely_dev, likely_prod, possible)
    signals = enrichment(
        *records,
        scores={
            "CVE-2024-0002": score("CVE-2024-0002", 0.99, epss=0.9),
            "CVE-2024-0003": score("CVE-2024-0003", 0.91, epss=0.1),
        },
        kev={"CVE-2024-0001": kev_entry("CVE-2024-0001")},
    )
    vulns = {tool: [exploited, likely_dev], LIB: [likely_prod, possible]}
    result = rank(vulns, signals, dev_only={tool})
    assert [f.id for f in result.findings] == ["GHSA-1", "GHSA-3", "GHSA-2", "GHSA-4"]
    assert [f.tier for f in result.findings] == [Tier.EXPLOITED, Tier.LIKELY, Tier.LIKELY, Tier.POSSIBLE]
    assert [f.dev_only for f in result.findings] == [True, False, True, False]
    assert result.findings[0].reasons[-1] == "listed as development only"
    assert "listed as development only" not in result.findings[1].reasons
    assert [f.id for f in rank(vulns, signals).findings] == ["GHSA-1", "GHSA-2", "GHSA-3", "GHSA-4"]
