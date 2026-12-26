import json
from datetime import UTC, datetime, timedelta, timezone
from importlib.metadata import version

import pytest

from vuln_triage.enrich import Enrichment
from vuln_triage.lookup import Lookup, Unreadable
from vuln_triage.output import printable, table, to_json
from vuln_triage.parsers import Package, Parsed
from vuln_triage.rank import Finding, Ranking, Tier, Upgrade
from vuln_triage.scan import Report
from vuln_triage.sources.epss import Score
from vuln_triage.sources.kev import Entry

T0 = datetime(2026, 12, 19, 9, 30, tzinfo=UTC)
LOG = Package("PyPI", "kev-demo", "1.0.0")
JINJA2 = Package("PyPI", "jinja2", "2.11.2")
FLASK = Package("PyPI", "flask", "2.0.0")
KEV_FINDING = Finding(
    LOG,
    ("GHSA-kevd-emo0-0001",),
    ("CVE-2021-44228",),
    "Remote code execution in kev-demo",
    "CRITICAL",
    Score("CVE-2021-44228", 0.99, 1.0, "2026-12-18"),
    Entry("CVE-2021-44228", "2021-12-10", True, "Apache Log4j2 RCE"),
    "1.0.1",
    Tier.EXPLOITED,
    ("on KEV since 2021-12-10, used in ransomware", "EPSS 0.99, top 1%", "severity critical, with a fix"),
)
JINJA_FINDING = Finding(
    JINJA2,
    ("GHSA-g3rq-g295-4j3m", "PYSEC-2021-66"),
    ("CVE-2020-28493",),
    "Regular expression denial of service in Jinja2",
    "MODERATE",
    Score("CVE-2020-28493", 0.004, 0.42, "2026-12-18"),
    None,
    "2.11.3",
    Tier.POSSIBLE,
    ("EPSS under 0.01, top 58%", "severity moderate"),
)
NO_FIX = Finding(
    JINJA2,
    ("GHSA-nofx-0000-0000",),
    (),
    "",
    None,
    None,
    None,
    None,
    Tier.NO_CVE,
    ("no CVE id, so no EPSS or KEV data",),
)


def report(  # noqa: PLR0913 - a test builder, every argument optional
    findings: list[Finding] | None = None,
    upgrades: list[Upgrade] | None = None,
    packages: list[Package] | None = None,
    *,
    offline: bool = False,
    lookup: Lookup | None = None,
    enrichment: Enrichment | None = None,
    skipped: list[str] | None = None,
) -> Report:
    found = lookup or Lookup(oldest=T0)
    enriched = enrichment or Enrichment(
        kev_version="2026.12.18", kev_fetched=T0 + timedelta(minutes=1), epss_oldest=T0 + timedelta(minutes=1)
    )
    return Report(
        "requirements.txt",
        "requirements",
        Parsed(packages if packages is not None else [LOG, JINJA2, FLASK], skipped or []),
        found,
        enriched,
        Ranking(findings or [], upgrades or [], kev_checked=enriched.kev_checked),
        offline,
    )


def full_report() -> Report:
    return report(
        [KEV_FINDING, JINJA_FINDING, NO_FIX],
        [Upgrade(LOG, "1.0.1", ()), Upgrade(JINJA2, "2.11.3", ("GHSA-nofx-0000-0000",))],
        skipped=["line 4: django is not pinned to one version"],
    )


def test_table_of_a_full_report() -> None:
    assert table(full_report()) == (
        "requirements.txt (requirements): 3 packages, 3 findings\n"
        "\n"
        "#  Tier           Package         Advisory             EPSS   Severity  Fix\n"
        "1  Exploited now  kev-demo 1.0.0  GHSA-kevd-emo0-0001  0.99   critical  1.0.1\n"
        "   on KEV since 2021-12-10, used in ransomware; EPSS 0.99, top 1%; severity critical, with a fix\n"
        "   Remote code execution in kev-demo\n"
        "2  Possible       jinja2 2.11.2   GHSA-g3rq-g295-4j3m  <0.01  moderate  2.11.3\n"
        "   EPSS under 0.01, top 58%; severity moderate\n"
        "   Regular expression denial of service in Jinja2\n"
        "3  No CVE         jinja2 2.11.2   GHSA-nofx-0000-0000  -      -         none\n"
        "   no CVE id, so no EPSS or KEV data\n"
        "\n"
        "Upgrades\n"
        "  kev-demo 1.0.0 -> 1.0.1\n"
        "  jinja2 2.11.2 -> 2.11.3; no fixed version for GHSA-nofx-0000-0000\n"
        "\n"
        "Not checked\n"
        "  line 4: django is not pinned to one version\n"
        "\n"
        "Data: OSV from 2026-12-19 09:30 UTC, EPSS from 2026-12-19 09:31 UTC, "
        "KEV catalog 2026.12.18 from 2026-12-19 09:31 UTC\n"
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("plain", "plain"),
        ("\x1b]0;owned\x07title", "]0;owned title"),  # OSC: would set the terminal title
        ("red\x1b[31m text", "red [31m text"),
        ("two\nlines\r\n", "two lines"),
        ("a\u2028b\u2029c", "a b c"),  # Unicode line and paragraph separators
        ("safe\u202eexe.txt", "safe exe.txt"),  # right-to-left override
        ("x\u2066y\u2069z\u200f", "x y z"),
        ("\x9b31m", "31m"),  # the one-byte C1 form of ESC [
        ("  padded  ", "padded"),
    ],
)
def test_printable_removes_what_a_terminal_would_act_on(text: str, expected: str) -> None:
    assert printable(text, 100) == expected


def test_printable_caps_long_text() -> None:
    assert printable("a" * 10, 10) == "a" * 10
    assert printable("a" * 11, 10) == "a" * 9 + "…"


def test_hostile_names_and_summaries_print_as_plain_text() -> None:
    evil = Package("npm", "\x1b[2Jwipe", "1.0.0\x1b]0;x\x07")
    finding = Finding(
        evil,
        ("GHSA-evil\u202e",),
        ("CVE-2026-0001",),
        "line one\nline two \x1b[31mred",
        "HIGH",
        None,
        None,
        "1.0.1\n",
        Tier.POSSIBLE,
        ("no EPSS score yet",),
    )
    unreadable = Lookup(oldest=T0, unreadable=[Unreadable(evil, "GHSA-x\x1b", "bad\nrecord")])
    shown = table(
        report(
            [finding],
            [Upgrade(evil, "1.0.1\x07", ())],
            [evil],
            lookup=unreadable,
            skipped=["line 2: \x1b[31m not pinned"],
        )
    )
    assert not any(c in shown for c in "\x1b\x07\x9b\r\u202e")
    assert "line one line two" in shown
    # Every line is one the table made: nothing hostile added a line break.
    assert len(shown.splitlines()) == 15


@pytest.mark.parametrize(
    ("packages", "not_fetched", "offline", "expected"),
    [
        ([], [], False, "No packages found to check."),
        ([JINJA2, FLASK], [], False, "No known vulnerabilities in 2 packages."),
        ([JINJA2], [], False, "No known vulnerabilities in 1 package."),
        ([JINJA2, FLASK], [FLASK], False, "No known vulnerabilities in the 1 of 2 packages checked."),
        (
            [JINJA2, FLASK],
            [JINJA2, FLASK],
            True,
            "None of the 2 packages could be checked, so this is not a clean result.",
        ),
    ],
)
def test_a_clean_result_says_how_much_was_checked(
    packages: list[Package], not_fetched: list[Package], offline: bool, expected: str
) -> None:
    shown = table(report(packages=packages, lookup=Lookup(not_fetched=not_fetched), offline=offline))
    assert shown.splitlines()[2] == expected


@pytest.mark.parametrize(
    ("unreadable", "expected"),
    [
        (1, "Nothing could be ranked: OSV listed 1 advisory that couldn't be read. See Not checked."),
        (2, "Nothing could be ranked: OSV listed 2 advisories that couldn't be read. See Not checked."),
    ],
)
def test_unreadable_advisories_are_not_a_clean_result(unreadable: int, expected: str) -> None:
    gone = [Unreadable(JINJA2, f"PYSEC-2021-{n}", "OSV answered 500") for n in range(unreadable)]
    shown = table(report(packages=[JINJA2, FLASK], lookup=Lookup(oldest=T0, unreadable=gone)))
    assert shown.splitlines()[2] == expected
    assert "No known vulnerabilities" not in shown


def test_packages_not_fetched_say_why() -> None:
    offline = table(report(packages=[FLASK], lookup=Lookup(not_fetched=[FLASK]), offline=True))
    online = table(report(packages=[FLASK], lookup=Lookup(not_fetched=[FLASK])))
    assert "  flask 2.0.0: not in the cache\n" in offline
    assert ", offline)" in offline.splitlines()[0]
    assert "  flask 2.0.0: OSV couldn't be reached and nothing was cached\n" in online


def test_unreadable_records_and_missing_epss_are_listed() -> None:
    lookup = Lookup(oldest=T0, unreadable=[Unreadable(JINJA2, "PYSEC-2021-66", "not in the cache")])
    enrichment = Enrichment(epss_missing=["CVE-2020-28493", "CVE-2024-34064"], kev_checked=False)
    shown = table(report([JINJA_FINDING], lookup=lookup, enrichment=enrichment))
    assert "  PYSEC-2021-66 for jinja2 2.11.2: not in the cache\n" in shown
    assert "  no EPSS answer for 2 CVEs: CVE-2020-28493, CVE-2024-34064\n" in shown
    assert shown.endswith("Data: OSV from 2026-12-19 09:30 UTC, KEV not checked\n")


def test_warnings_are_shown() -> None:
    lookup = Lookup(oldest=T0, warnings=["OSV timed out. Using cached data where there is some."])
    enrichment = Enrichment(kev_checked=False, warnings=["No KEV list is available, ..."])
    shown = table(report(lookup=lookup, enrichment=enrichment))
    assert (
        "Warnings\n  OSV timed out. Using cached data where there is some.\n  No KEV list is available, ...\n" in shown
    )


def test_withdrawn_advisories_are_named_but_not_ranked() -> None:
    ranking = report()
    ranking.ranking.withdrawn.append((JINJA2, "GHSA-gone-0000-0000"))
    assert "Withdrawn advisories, not ranked: GHSA-gone-0000-0000 (jinja2 2.11.2)\n" in table(ranking)


def test_ecosystem_is_shown_when_the_file_mixes_them() -> None:
    lodash = Package("npm", "lodash", "4.17.20")
    finding = Finding(lodash, ("GHSA-35jh-r3h4-6jhm",), (), "", None, None, None, None, Tier.NO_CVE, ("x",))
    shown = table(report([finding], [Upgrade(lodash, None, ("GHSA-35jh-r3h4-6jhm",))], [lodash, JINJA2]))
    assert "npm/lodash 4.17.20  GHSA-35jh-r3h4-6jhm" in shown
    assert "  npm/lodash 4.17.20: no fixed version for GHSA-35jh-r3h4-6jhm\n" in shown


@pytest.mark.parametrize(
    ("upgrade", "expected"),
    [
        (Upgrade(JINJA2, "3.1.6", ()), "jinja2 2.11.2 -> 3.1.6"),
        (Upgrade(JINJA2, "3.1.6", ("GHSA-a", "GHSA-b")), "jinja2 2.11.2 -> 3.1.6; no fixed version for GHSA-a, GHSA-b"),
        (Upgrade(JINJA2, None, ("GHSA-a",)), "jinja2 2.11.2: no fixed version for GHSA-a"),
        (
            Upgrade(JINJA2, None, (), "no single fixed version clears every advisory"),
            "jinja2 2.11.2: no single fixed version clears every advisory",
        ),
        (
            Upgrade(JINJA2, None, ("GHSA-a",), "version '2.11.2' can't be compared, so no upgrade is suggested"),
            "jinja2 2.11.2: version '2.11.2' can't be compared, so no upgrade is suggested; "
            "no fixed version for GHSA-a",
        ),
    ],
)
def test_upgrade_lines(upgrade: Upgrade, expected: str) -> None:
    shown = table(report([JINJA_FINDING], [upgrade]))
    assert f"Upgrades\n  {expected}\n" in shown


def test_data_line_when_nothing_was_looked_up() -> None:
    shown = table(report(packages=[], lookup=Lookup(), enrichment=Enrichment()))
    assert shown.endswith("Data: nothing looked up\n")


def test_times_are_shown_in_utc() -> None:
    karachi = timezone(timedelta(hours=5))
    shown = table(report(lookup=Lookup(oldest=datetime(2026, 12, 19, 14, 30, tzinfo=karachi)), enrichment=Enrichment()))
    assert shown.endswith("Data: OSV from 2026-12-19 09:30 UTC\n")


def test_json_of_a_full_report() -> None:
    data = to_json(full_report())
    assert json.loads(json.dumps(data)) == data
    assert data["version"] == 1
    assert data["tool"] == {"name": "vuln-triage", "version": version("vuln-triage")}
    assert data["input"] == {"file": "requirements.txt", "format": "requirements", "packages": 3}
    assert data["offline"] is False
    assert data["sources"] == {
        "osv_oldest": "2026-12-19T09:30:00+00:00",
        "epss_oldest": "2026-12-19T09:31:00+00:00",
        "kev_checked": True,
        "kev_version": "2026.12.18",
        "kev_fetched": "2026-12-19T09:31:00+00:00",
    }
    first, second, third = data["findings"]
    assert first == {
        "rank": 1,
        "tier": "exploited",
        "tier_label": "Exploited now",
        "package": {"ecosystem": "PyPI", "name": "kev-demo", "version": "1.0.0"},
        "id": "GHSA-kevd-emo0-0001",
        "ids": ["GHSA-kevd-emo0-0001"],
        "cves": ["CVE-2021-44228"],
        "summary": "Remote code execution in kev-demo",
        "severity": "CRITICAL",
        "epss": {"score": 0.99, "percentile": 1.0, "date": "2026-12-18"},
        "kev": {"cve": "CVE-2021-44228", "added": "2021-12-10", "ransomware": True},
        "fixed": "1.0.1",
        "dev_only": False,
        "reasons": [
            "on KEV since 2021-12-10, used in ransomware",
            "EPSS 0.99, top 1%",
            "severity critical, with a fix",
        ],
        "note": None,
    }
    assert (second["tier"], second["ids"], second["kev"]) == (
        "possible",
        ["GHSA-g3rq-g295-4j3m", "PYSEC-2021-66"],
        None,
    )
    assert (third["tier"], third["epss"], third["fixed"], third["severity"]) == ("no_cve", None, None, None)
    assert data["upgrades"][1] == {
        "package": {"ecosystem": "PyPI", "name": "jinja2", "version": "2.11.2"},
        "to": "2.11.3",
        "unfixed": ["GHSA-nofx-0000-0000"],
        "problem": None,
    }
    assert data["not_checked"] == {
        "skipped": ["line 4: django is not pinned to one version"],
        "not_fetched": [],
        "unreadable": [],
        "epss_missing": [],
    }
    assert data["withdrawn"] == []
    assert data["warnings"] == []


def test_json_lists_every_gap() -> None:
    lookup = Lookup(
        not_fetched=[FLASK],
        unreadable=[Unreadable(JINJA2, "PYSEC-2021-66", "not in the cache")],
        warnings=["OSV timed out."],
    )
    enrichment = Enrichment(kev_checked=False, epss_missing=["CVE-2020-28493"], warnings=["No KEV list."])
    base = report(offline=True, lookup=lookup, enrichment=enrichment)
    base.ranking.withdrawn.append((JINJA2, "GHSA-gone-0000-0000"))
    data = to_json(base)
    assert data["offline"] is True
    assert data["sources"]["kev_checked"] is False
    assert data["sources"]["osv_oldest"] is None
    assert data["not_checked"]["not_fetched"] == [{"ecosystem": "PyPI", "name": "flask", "version": "2.0.0"}]
    assert data["not_checked"]["unreadable"] == [
        {
            "package": {"ecosystem": "PyPI", "name": "jinja2", "version": "2.11.2"},
            "id": "PYSEC-2021-66",
            "reason": "not in the cache",
        }
    ]
    assert data["not_checked"]["epss_missing"] == ["CVE-2020-28493"]
    assert data["withdrawn"] == [
        {"package": {"ecosystem": "PyPI", "name": "jinja2", "version": "2.11.2"}, "id": "GHSA-gone-0000-0000"}
    ]
    assert data["warnings"] == ["OSV timed out.", "No KEV list."]


def test_json_keeps_hostile_text_but_escapes_it() -> None:
    evil = Package("npm", "\x1b[2Jwipe", "1.0.0")
    data = to_json(report(packages=[evil], skipped=["\x1b]0;x\x07"]))
    text = json.dumps(data)
    assert "\x1b" not in text
    assert "\\u001b[2Jwipe" not in text  # the package count only, no names in input
    assert json.loads(text)["not_checked"]["skipped"] == ["\x1b]0;x\x07"]
