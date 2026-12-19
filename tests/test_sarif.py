import hashlib
import json
from dataclasses import replace
from importlib.metadata import version
from typing import Any

import pytest
from test_output import FLASK, JINJA2, JINJA_FINDING, KEV_FINDING, T0, full_report, report

from vuln_triage.enrich import Enrichment
from vuln_triage.lookup import Lookup, Unreadable
from vuln_triage.parsers import Package
from vuln_triage.rank import Finding, Tier, Upgrade
from vuln_triage.sarif import artifact_uri, sarif


def run_of(data: dict[str, Any]) -> Any:
    (run,) = data["runs"]
    return run


def test_sarif_of_a_full_report() -> None:
    data = sarif(full_report())
    assert json.loads(json.dumps(data)) == data
    assert data["version"] == "2.1.0"
    assert data["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run = run_of(data)
    driver = run["tool"]["driver"]
    assert (driver["name"], driver["version"]) == ("vuln-triage", version("vuln-triage"))
    assert [r["id"] for r in driver["rules"]] == ["GHSA-kevd-emo0-0001", "GHSA-g3rq-g295-4j3m", "GHSA-nofx-0000-0000"]
    kev_rule = driver["rules"][0]
    assert kev_rule["shortDescription"] == {"text": "Remote code execution in kev-demo"}
    assert kev_rule["helpUri"] == "https://osv.dev/vulnerability/GHSA-kevd-emo0-0001"
    assert kev_rule["help"]["text"] == (
        "Advisory GHSA-kevd-emo0-0001, CVE-2021-44228. Severity critical. "
        "Details: https://osv.dev/vulnerability/GHSA-kevd-emo0-0001"
    )
    assert kev_rule["properties"]["security-severity"] == "9.5"
    # No summary and no severity: the id stands in for the title and GitHub gets no severity.
    no_fix_rule = driver["rules"][2]
    assert no_fix_rule["shortDescription"] == {"text": "GHSA-nofx-0000-0000"}
    assert "security-severity" not in no_fix_rule["properties"]

    results = run["results"]
    assert [(r["ruleId"], r["ruleIndex"], r["level"]) for r in results] == [
        ("GHSA-kevd-emo0-0001", 0, "error"),
        ("GHSA-g3rq-g295-4j3m", 1, "warning"),
        ("GHSA-nofx-0000-0000", 2, "warning"),
    ]
    assert results[0]["message"]["text"] == (
        "kev-demo 1.0.0 is affected by GHSA-kevd-emo0-0001. Exploited now: on KEV since 2021-12-10, used in "
        "ransomware; EPSS 0.99, top 1%; severity critical, with a fix. Fixed in 1.0.1. Upgrading to 1.0.1 "
        "clears every advisory for this package that has a fix."
    )
    assert results[2]["message"]["text"].endswith("No fixed version is known.")
    assert results[0]["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}, "region": {"startLine": 1}}}
    ]
    assert results[0]["properties"] == {"tier": "exploited", "epss": 0.99, "kev": True}
    assert results[2]["properties"] == {"tier": "no_cve", "epss": None, "kev": False}

    (invocation,) = run["invocations"]
    assert invocation["executionSuccessful"] is True
    assert invocation["toolExecutionNotifications"] == [
        {"level": "warning", "message": {"text": "Skipped: line 4: django is not pinned to one version"}}
    ]


def test_levels_follow_the_tier_not_the_severity() -> None:
    likely = Finding(JINJA2, ("GHSA-a",), ("CVE-1",), "", "LOW", None, None, "3", Tier.LIKELY, ("x",))
    possible = Finding(FLASK, ("GHSA-b",), ("CVE-2",), "", "CRITICAL", None, None, None, Tier.POSSIBLE, ("x",))
    results = run_of(sarif(report([likely, possible])))["results"]
    assert [r["level"] for r in results] == ["error", "warning"]


@pytest.mark.parametrize(
    ("severity", "expected"), [("CRITICAL", "9.5"), ("HIGH", "8.0"), ("MODERATE", "5.5"), ("LOW", "2.0")]
)
def test_security_severity_comes_from_the_advisory(severity: str, expected: str) -> None:
    finding = Finding(JINJA2, ("GHSA-a",), ("CVE-1",), "", severity, None, None, None, Tier.POSSIBLE, ("x",))
    (rule,) = run_of(sarif(report([finding])))["tool"]["driver"]["rules"]
    assert rule["properties"]["security-severity"] == expected


def test_one_rule_for_an_advisory_affecting_two_packages() -> None:
    other = Package("PyPI", "jinja2-fork", "1.0.0")
    twin = replace(JINJA_FINDING, package=other)
    run = run_of(sarif(report([JINJA_FINDING, twin])))
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert [r["ruleIndex"] for r in run["results"]] == [0, 0]
    prints = [r["partialFingerprints"]["vulnTriageFinding/v1"] for r in run["results"]]
    assert prints[0] != prints[1]


def test_fingerprint_ignores_the_version() -> None:
    newer = Package("PyPI", "jinja2", "2.11.2.post1")
    moved = Finding(newer, JINJA_FINDING.ids, JINJA_FINDING.cves, "", None, None, None, None, Tier.POSSIBLE, ("x",))
    before = run_of(sarif(report([JINJA_FINDING])))["results"][0]["partialFingerprints"]
    after = run_of(sarif(report([moved])))["results"][0]["partialFingerprints"]
    assert before == after == {"vulnTriageFinding/v1": hashlib.sha256(b"PyPI\0jinja2\0GHSA-g3rq-g295-4j3m").hexdigest()}


def test_upgrade_problem_is_in_the_message() -> None:
    stuck = Upgrade(JINJA2, None, (), "no single fixed version clears every advisory; upgrade in steps")
    (result,) = run_of(sarif(report([JINJA_FINDING], [stuck])))["results"]
    assert result["message"]["text"].endswith(
        "Fixed in 2.11.3. Upgrade: no single fixed version clears every advisory; upgrade in steps."
    )


def test_an_incomplete_scan_is_not_successful_and_says_why() -> None:
    lookup = Lookup(
        oldest=T0,
        not_fetched=[FLASK],
        unreadable=[Unreadable(JINJA2, "PYSEC-2021-66", "OSV answered 500 for /v1/vulns/PYSEC-2021-66, 4 attempts")],
        warnings=["OSV timed out. Using cached data where there is some."],
    )
    enrichment = Enrichment(kev_checked=False, epss_missing=["CVE-2020-28493"], warnings=["No KEV list."])
    (invocation,) = run_of(sarif(report(lookup=lookup, enrichment=enrichment, offline=True)))["invocations"]
    assert invocation["executionSuccessful"] is False
    assert invocation["toolExecutionNotifications"] == [
        {"level": "error", "message": {"text": "flask 2.0.0 was not checked: not in the cache"}},
        {
            "level": "error",
            "message": {
                "text": "PYSEC-2021-66 for jinja2 couldn't be read: "
                "OSV answered 500 for /v1/vulns/PYSEC-2021-66, 4 attempts"
            },
        },
        {"level": "warning", "message": {"text": "OSV timed out. Using cached data where there is some."}},
        {"level": "warning", "message": {"text": "No KEV list."}},
        {"level": "warning", "message": {"text": "No EPSS answer for CVE-2020-28493"}},
    ]


def test_missing_kev_alone_still_counts_as_complete() -> None:
    # Every package and record was read; only the ranking signal is missing, and that's in the reasons.
    (invocation,) = run_of(sarif(report([KEV_FINDING], enrichment=Enrichment(kev_checked=False))))["invocations"]
    assert invocation["executionSuccessful"] is True


def test_no_findings_is_an_empty_but_valid_run() -> None:
    run = run_of(sarif(report()))
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


def test_hostile_text_is_cleaned() -> None:
    evil = Package("npm", "\x1b[2Jwipe", "1.0.0")
    finding = Finding(
        evil, ("GHSA-x",), (), "sum\x1b]0;x\x07mary\nline", None, None, None, "1.0.1\x1b", Tier.NO_CVE, ("r\x1b",)
    )
    text = json.dumps(sarif(report([finding], packages=[evil], skipped=["\x1b[31m"])))
    assert "\\u001b" not in text
    assert "\\u0007" not in text
    assert "\\n" not in text


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        ("requirements.txt", "requirements.txt"),
        ("./backend/uv.lock", "backend/uv.lock"),
        ("backend\\poetry.lock", "backend/poetry.lock"),
        ("sbom files/app #1.cdx.json", "sbom%20files/app%20%231.cdx.json"),
        ("/home/runner/work/app/package-lock.json", "file:///home/runner/work/app/package-lock.json"),
        ("C:\\work\\app\\requirements.txt", "file:///C:/work/app/requirements.txt"),
    ],
)
def test_artifact_uri(file: str, expected: str) -> None:
    assert artifact_uri(file) == expected
