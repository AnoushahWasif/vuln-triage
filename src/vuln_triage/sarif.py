"""A scan report as SARIF 2.1.0, for GitHub code scanning.

GitHub turns each result into an alert and closes open alerts that a later upload doesn't repeat.
So a scan that couldn't check every package is marked executionSuccessful false and says what it
missed: uploading it as if it were complete would close real alerts.
"""

import hashlib
from importlib.metadata import version
from pathlib import PurePath, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import quote

from vuln_triage.output import printable
from vuln_triage.rank import Finding, Tier, Upgrade
from vuln_triage.scan import Report

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/AnoushahWasif/vuln-triage"
# GitHub reads security-severity on a CVSS-like scale: over 9.0 critical, 7.0 high, 4.0 medium, else low.
# It comes from the advisory's own severity; our tier goes in the level and the message instead.
SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MODERATE": "5.5", "LOW": "2.0"}
LEVEL = {Tier.EXPLOITED: "error", Tier.LIKELY: "error", Tier.POSSIBLE: "warning", Tier.NO_CVE: "warning"}
FINGERPRINT = "vulnTriageFinding/v1"


def sarif(report: Report) -> dict[str, Any]:
    uri = artifact_uri(report.file)
    upgrades = {u.package: u for u in report.ranking.upgrades}
    rules: dict[str, int] = {}
    rule_list: list[dict[str, Any]] = []
    results = []
    for position, finding in enumerate(report.ranking.findings):
        if finding.id not in rules:
            rules[finding.id] = len(rule_list)
            rule_list.append(_rule(finding))
        result = _result(finding, rules[finding.id], uri, upgrades.get(finding.package))
        if position < len(report.notes):
            note = report.notes[position]
            result["properties"]["note"] = {"text": note.text, "source": note.source}
        results.append(result)
    complete = not report.lookup.not_fetched and not report.lookup.unreadable
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vuln-triage",
                        "version": version("vuln-triage"),
                        "informationUri": INFORMATION_URI,
                        "rules": rule_list,
                    }
                },
                "invocations": [{"executionSuccessful": complete, "toolExecutionNotifications": _notes(report)}],
                "results": results,
            }
        ],
    }


def artifact_uri(file: str) -> str:
    """The input file as SARIF wants it: relative and POSIX-style, or a file:// URI if absolute."""
    windows = PureWindowsPath(file)
    path: PurePath = windows if windows.drive or "\\" in file else PurePosixPath(file)
    if path.is_absolute():
        return path.as_uri()
    return quote(path.as_posix(), safe="/")


def _rule(finding: Finding) -> dict[str, Any]:
    title = printable(finding.summary, 200) or finding.id
    rule: dict[str, Any] = {
        "id": finding.id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": title},
        "helpUri": f"https://osv.dev/vulnerability/{quote(finding.id, safe='')}",
        "help": {"text": _help(finding)},
        "properties": {"tags": ["security", "vulnerability", "dependency"]},
    }
    if finding.severity in SECURITY_SEVERITY:
        rule["properties"]["security-severity"] = SECURITY_SEVERITY[finding.severity]
    return rule


def _help(finding: Finding) -> str:
    ids = ", ".join(printable(i, 40) for i in (*finding.ids, *finding.cves))
    severity = f" Severity {finding.severity.lower()}." if finding.severity else ""
    return f"Advisory {ids}.{severity} Details: https://osv.dev/vulnerability/{quote(finding.id, safe='')}"


def _result(finding: Finding, index: int, uri: str, upgrade: Upgrade | None) -> dict[str, Any]:
    package = finding.package
    key = f"{package.ecosystem}\0{package.name}\0{finding.id}".encode()
    return {
        "ruleId": finding.id,
        "ruleIndex": index,
        "level": LEVEL[finding.tier],
        "message": {"text": _message(finding, upgrade)},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}],
        # Name and advisory, not the version: an upgrade that's still affected keeps the same alert.
        "partialFingerprints": {FINGERPRINT: hashlib.sha256(key).hexdigest()},
        "properties": {
            "tier": finding.tier.name.lower(),
            "epss": finding.epss.epss if finding.epss else None,
            "kev": finding.kev is not None,
        },
    }


def _message(finding: Finding, upgrade: Upgrade | None) -> str:
    package = printable(f"{finding.package.name} {finding.package.version}", 80)
    reasons = printable("; ".join(finding.reasons), 300)
    text = f"{package} is affected by {printable(finding.id, 40)}. {finding.tier.label}: {reasons}."
    if finding.fixed is None:
        text += " No fixed version is known."
    else:
        text += f" Fixed in {printable(finding.fixed, 40)}."
        if upgrade is not None and upgrade.to is not None:
            text += f" Upgrading to {printable(upgrade.to, 40)} clears every advisory for this package that has a fix."
        elif upgrade is not None and upgrade.problem is not None:
            text += f" Upgrade: {upgrade.problem}."
    return text


def _notes(report: Report) -> list[dict[str, Any]]:
    """What wasn't checked: errors where a package or record was missed, warnings otherwise."""
    why = "not in the cache" if report.offline else "OSV couldn't be reached and nothing was cached"
    errors = [f"{printable(f'{p.name} {p.version}', 80)} was not checked: {why}" for p in report.lookup.not_fetched]
    errors += [
        f"{printable(u.id, 40)} for {printable(u.package.name, 60)} couldn't be read: {printable(u.reason, 160)}"
        for u in report.lookup.unreadable
    ]
    warnings = [f"Skipped: {printable(s, 200)}" for s in report.parsed.skipped]
    warnings += [printable(w, 300) for w in (*report.lookup.warnings, *report.enrichment.warnings)]
    if report.enrichment.epss_missing:
        warnings.append(f"No EPSS answer for {', '.join(report.enrichment.epss_missing)}")
    return [{"level": "error", "message": {"text": t}} for t in errors] + [
        {"level": "warning", "message": {"text": t}} for t in warnings
    ]
