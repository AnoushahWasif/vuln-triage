"""A scan report as a table for a terminal, or as JSON for scripts.

Every string here came from a lockfile, an SBOM or a third-party advisory. The table removes
control characters (terminal escapes), line breaks and bidi overrides before printing; JSON escapes
them itself.
"""

import re
from datetime import UTC, datetime
from importlib.metadata import version
from typing import Any

from vuln_triage.notes import Note
from vuln_triage.parsers import Package
from vuln_triage.rank import Finding, Upgrade
from vuln_triage.scan import Report

JSON_VERSION = 1
SUMMARY_WIDTH = 100
_UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]+")


def printable(text: str, limit: int) -> str:
    text = _UNPRINTABLE.sub(" ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def table(report: Report) -> str:
    findings = report.ranking.findings
    several = len({p.ecosystem for p in report.parsed.packages}) > 1
    lines = [_heading(report), ""]
    if findings:
        lines += _findings(findings, several)
    else:
        lines += [_clean_result(report), ""]
    if report.ranking.upgrades:
        lines += ["Upgrades", *(f"  {_upgrade(u, several)}" for u in report.ranking.upgrades), ""]
    if report.ranking.withdrawn:
        shown = ", ".join(f"{printable(i, 40)} ({_package(p, several)})" for p, i in report.ranking.withdrawn)
        lines += [f"Withdrawn advisories, not ranked: {shown}", ""]
    gaps = _not_checked(report, several)
    if gaps:
        lines += ["Not checked", *(f"  {g}" for g in gaps), ""]
    warnings = [*report.lookup.warnings, *report.enrichment.warnings]
    if warnings:
        lines += ["Warnings", *(f"  {printable(w, 300)}" for w in warnings), ""]
    lines.append(_data_line(report))
    return "\n".join(lines) + "\n"


def to_json(report: Report) -> dict[str, Any]:
    enrichment = report.enrichment
    return {
        "version": JSON_VERSION,
        "tool": {"name": "vuln-triage", "version": version("vuln-triage")},
        "input": {"file": report.file, "format": report.input_format, "packages": len(report.parsed.packages)},
        "offline": report.offline,
        "sources": {
            "osv_oldest": _iso(report.lookup.oldest),
            "epss_oldest": _iso(enrichment.epss_oldest),
            "kev_checked": enrichment.kev_checked,
            "kev_version": enrichment.kev_version,
            "kev_fetched": _iso(enrichment.kev_fetched),
        },
        "findings": [_finding_json(n, f, _note(report, n - 1)) for n, f in enumerate(report.ranking.findings, 1)],
        "upgrades": [
            {"package": _package_json(u.package), "to": u.to, "unfixed": list(u.unfixed), "problem": u.problem}
            for u in report.ranking.upgrades
        ],
        "withdrawn": [{"package": _package_json(p), "id": i} for p, i in report.ranking.withdrawn],
        "not_checked": {
            "skipped": report.parsed.skipped,
            "not_fetched": [_package_json(p) for p in report.lookup.not_fetched],
            "unreadable": [
                {"package": _package_json(u.package), "id": u.id, "reason": u.reason} for u in report.lookup.unreadable
            ],
            "epss_missing": enrichment.epss_missing,
        },
        "warnings": [*report.lookup.warnings, *enrichment.warnings],
    }


def _heading(report: Report) -> str:
    packages = len(report.parsed.packages)
    findings = len(report.ranking.findings)
    mode = ", offline" if report.offline else ""
    return (
        f"{printable(report.file, 120)} ({report.input_format}{mode}): "
        f"{count(packages, 'package')}, {count(findings, 'finding')}"
    )


def _findings(findings: list[Finding], several: bool) -> list[str]:
    rows = [("#", "Tier", "Package", "Advisory", "EPSS", "Severity", "Fix")]
    for n, f in enumerate(findings, 1):
        rows.append(
            (
                str(n),
                f.tier.label,
                _package(f.package, several),
                printable(f.id, 40),
                _epss(f),
                (f.severity or "-").lower(),
                printable(f.fixed, 40) if f.fixed else "none",
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    indent = " " * (widths[0] + 2)
    lines = [_row(rows[0], widths)]
    for row, f in zip(rows[1:], findings, strict=True):
        lines += [_row(row, widths), indent + printable("; ".join(f.reasons), 200)]
        if f.summary:
            lines.append(indent + printable(f.summary, SUMMARY_WIDTH))
    return [*lines, ""]


def _row(cells: tuple[str, ...], widths: list[int]) -> str:
    return "  ".join(cell.ljust(width) for cell, width in zip(cells, widths, strict=True)).rstrip()


def _clean_result(report: Report) -> str:
    total = len(report.parsed.packages)
    checked = total - len(report.lookup.not_fetched)
    if total == 0:
        return "No packages found to check."
    if checked == 0:
        return f"None of the {count(total, 'package')} could be checked, so this is not a clean result."
    if report.lookup.unreadable:
        # OSV listed advisories for these packages; not being able to read them isn't "no vulnerabilities".
        unread = count(len(report.lookup.unreadable), "advisory", "advisories")
        return f"Nothing could be ranked: OSV listed {unread} that couldn't be read. See Not checked."
    if checked < total:
        return f"No known vulnerabilities in the {checked} of {total} packages checked."
    return f"No known vulnerabilities in {count(total, 'package')}."


def _upgrade(upgrade: Upgrade, several: bool) -> str:
    text = _package(upgrade.package, several)
    if upgrade.to is not None:
        text += f" -> {printable(upgrade.to, 40)}"
    if upgrade.problem is not None:
        text += f": {upgrade.problem}"
    if upgrade.unfixed:
        ids = ", ".join(printable(i, 40) for i in upgrade.unfixed)
        text += f"; no fixed version for {ids}" if upgrade.to or upgrade.problem else f": no fixed version for {ids}"
    return text


def _not_checked(report: Report, several: bool) -> list[str]:
    why = "not in the cache" if report.offline else "OSV couldn't be reached and nothing was cached"
    gaps = [printable(s, 200) for s in report.parsed.skipped]
    gaps += [f"{_package(p, several)}: {why}" for p in report.lookup.not_fetched]
    gaps += [
        f"{printable(u.id, 40)} for {_package(u.package, several)}: {printable(u.reason, 160)}"
        for u in report.lookup.unreadable
    ]
    missing = report.enrichment.epss_missing
    if missing:
        gaps.append(f"no EPSS answer for {count(len(missing), 'CVE')}: {', '.join(missing)}")
    return gaps


def _data_line(report: Report) -> str:
    enrichment = report.enrichment
    parts = []
    if report.lookup.oldest is not None:
        parts.append(f"OSV from {_shown(report.lookup.oldest)}")
    if enrichment.epss_oldest is not None:
        parts.append(f"EPSS from {_shown(enrichment.epss_oldest)}")
    if not enrichment.kev_checked:
        parts.append("KEV not checked")
    elif enrichment.kev_fetched is not None:
        catalog = printable(enrichment.kev_version or "unknown", 40)
        parts.append(f"KEV catalog {catalog} from {_shown(enrichment.kev_fetched)}")
    return "Data: " + (", ".join(parts) if parts else "nothing looked up")


def _package(package: Package, several: bool) -> str:
    text = f"{package.name} {package.version}"
    if several:
        text = f"{package.ecosystem}/{text}"
    return printable(text, 60)


def _epss(finding: Finding) -> str:
    if finding.epss is None:
        return "-"
    return "<0.01" if finding.epss.epss < 0.01 else f"{finding.epss.epss:.2f}"


def count(n: int, noun: str, plural: str = "") -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {plural or noun + 's'}"


def _shown(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _iso(when: datetime | None) -> str | None:
    return when.isoformat() if when is not None else None


def _package_json(package: Package) -> dict[str, str]:
    return {"ecosystem": package.ecosystem, "name": package.name, "version": package.version}


def _note(report: Report, index: int) -> Note | None:
    return report.notes[index] if index < len(report.notes) else None


def _finding_json(position: int, finding: Finding, note: Note | None) -> dict[str, Any]:
    epss, kev = finding.epss, finding.kev
    return {
        "rank": position,
        "tier": finding.tier.name.lower(),
        "tier_label": finding.tier.label,
        "package": _package_json(finding.package),
        "id": finding.id,
        "ids": list(finding.ids),
        "cves": list(finding.cves),
        "summary": finding.summary,
        "severity": finding.severity,
        "epss": None if epss is None else {"score": epss.epss, "percentile": epss.percentile, "date": epss.date},
        "kev": None if kev is None else {"cve": kev.cve, "added": kev.added, "ransomware": kev.ransomware},
        "fixed": finding.fixed,
        "dev_only": finding.dev_only,
        "reasons": list(finding.reasons),
        "note": None if note is None else {"text": note.text, "source": note.source, "rejected": note.rejected},
    }
