"""Order findings by what to fix first, say why, and pick one upgrade per package.

Pure functions over the lookup and enrichment results; no I/O (ARCHITECTURE, Ranking).

Tiers, not a weighted score, so the reason for a position stays visible:
1. Exploited now: on the KEV list.
2. Likely: EPSS percentile of LIKELY_PERCENTILE or above, or critical severity with a fix.
3. Possible: any other finding with a CVE.
4. No CVE: no EPSS or KEV data can exist for it.
Inside a tier: production packages first, then higher EPSS, then higher severity. Being used in
development only never changes the tier: projects that bundle their code list shipped libraries as
development dependencies, and build tools run with secrets around.
"""

import math
from collections.abc import Set
from dataclasses import dataclass, field, replace
from enum import IntEnum

from vuln_triage.enrich import Enrichment
from vuln_triage.parsers import Package
from vuln_triage.sources.epss import Score
from vuln_triage.sources.kev import Entry
from vuln_triage.sources.osv import Vuln
from vuln_triage.versions import VersionError, first_clear, sort_key

LIKELY_PERCENTILE = 0.90
# "Listed as", because the lockfile can be wrong about what ships: Bitwarden's desktop app has
# Electron as a development dependency.
DEV_ONLY = "listed as development only"
SEVERITY_RANK = {"LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}


class Tier(IntEnum):
    EXPLOITED = 1
    LIKELY = 2
    POSSIBLE = 3
    NO_CVE = 4

    @property
    def label(self) -> str:
        return {1: "Exploited now", 2: "Likely", 3: "Possible", 4: "No CVE"}[self.value]


@dataclass(frozen=True)
class Finding:
    package: Package
    ids: tuple[str, ...]  # the advisories merged into this finding, the one to show first
    cves: tuple[str, ...]
    summary: str
    severity: str | None
    epss: Score | None
    kev: Entry | None
    fixed: str | None  # smallest version that fixes it; None if none is known
    tier: Tier
    reasons: tuple[str, ...]
    dev_only: bool = False  # the lockfile says development only; False also means it doesn't say

    @property
    def id(self) -> str:
        return self.ids[0]


@dataclass(frozen=True)
class Upgrade:
    package: Package
    to: str | None  # past the fix of every finding that has one
    unfixed: tuple[str, ...]  # findings with no known fix, which the upgrade doesn't clear
    problem: str | None = None


@dataclass
class Ranking:
    findings: list[Finding] = field(default_factory=list)
    upgrades: list[Upgrade] = field(default_factory=list)  # in the order of each package's top finding
    withdrawn: list[tuple[Package, str]] = field(default_factory=list)
    kev_checked: bool = True


def rank(vulns: dict[Package, list[Vuln]], enrichment: Enrichment, dev_only: Set[Package] = frozenset()) -> Ranking:
    result = Ranking(kev_checked=enrichment.kev_checked)
    for package, records in vulns.items():
        current = [r for r in records if not r.withdrawn]
        result.withdrawn.extend((package, r.id) for r in records if r.withdrawn)
        try:
            sort_key(package.ecosystem, package.version)
            problem = None
        except VersionError:
            problem = f"version {package.version!r} can't be compared, so no upgrade is suggested"
        groups = _copies(current)
        findings = [_finding(package, group, enrichment, problem is None) for group in groups]
        if not findings:
            continue
        if package in dev_only:
            findings = [replace(f, dev_only=True, reasons=(*f.reasons, DEV_ONLY)) for f in findings]
        result.findings.extend(findings)
        fixable = [_ranges(package, g) for g, f in zip(groups, findings, strict=True) if f.fixed is not None]
        to = _fix(package, [r for ranges in fixable for r in ranges]) if fixable else None
        if fixable and to is None:
            problem = "no single fixed version clears every advisory; upgrade in steps or check each one"
        result.upgrades.append(Upgrade(package, to, tuple(f.id for f in findings if f.fixed is None), problem))
    result.findings.sort(key=_order)
    first: dict[Package, int] = {}
    for position, finding in enumerate(result.findings):
        first.setdefault(finding.package, position)
    result.upgrades.sort(key=lambda u: first[u.package])
    return result


def _copies(records: list[Vuln]) -> list[list[Vuln]]:
    """Records that share an id or alias describe one problem (a GHSA and its PYSEC copy)."""
    groups: list[tuple[set[str], list[Vuln]]] = []
    for record in records:
        keys = {record.id, *record.aliases}
        joined = [g for g in groups if g[0] & keys]
        for g in joined:
            groups.remove(g)
            keys |= g[0]
        groups.append((keys, [r for g in joined for r in g[1]] + [record]))
    return [members for _, members in groups]


def _finding(package: Package, records: list[Vuln], enrichment: Enrichment, comparable: bool) -> Finding:
    records = sorted(records, key=_shown_first)
    # Indexed, not .get(): a record missing here is a caller bug, and a default would rank it "No CVE".
    signals = [enrichment.signals[r.id] for r in records]
    cves = tuple(sorted({c for s in signals for c in s.cves}))
    scores = [s.epss for s in signals if s.epss is not None]
    entries = [s.kev for s in signals if s.kev is not None]
    epss = max(scores, key=lambda s: (s.epss, s.percentile), default=None)
    kev = min(entries, key=lambda e: (e.added, e.cve), default=None)
    severity = max((r.severity for r in records), key=lambda s: SEVERITY_RANK.get(s or "", 0))
    facts = Finding(
        package=package,
        ids=tuple(r.id for r in records),
        cves=cves,
        summary=next((r.summary for r in records if r.summary), ""),
        severity=severity,
        epss=epss,
        kev=kev,
        fixed=_fix(package, _ranges(package, records)) if comparable else None,
        tier=Tier.POSSIBLE,
        reasons=(),
    )
    tier, reasons = _tier(facts, enrichment)
    return replace(facts, tier=tier, reasons=reasons)


def _shown_first(record: Vuln) -> tuple[int, str]:
    # GHSA records carry a severity and the best summaries; PYSEC next.
    prefix = record.id.split("-", 1)[0]
    return {"GHSA": 0, "PYSEC": 1}.get(prefix, 2), record.id


def _ranges(package: Package, records: list[Vuln]) -> list[tuple[tuple[str, str], ...]]:
    return [affected.events for record in records for affected in record.affecting(package)]


def _fix(package: Package, ranges: list[tuple[tuple[str, str], ...]]) -> str | None:
    """Copies can disagree, so a fix has to be clear of all their ranges."""
    return first_clear(package.ecosystem, package.version, ranges)


def _tier(finding: Finding, enrichment: Enrichment) -> tuple[Tier, tuple[str, ...]]:
    cves, epss, kev = finding.cves, finding.epss, finding.kev
    severity, fixed = finding.severity, finding.fixed
    if not cves:
        reasons = ["no CVE id, so no EPSS or KEV data"]
        if severity:
            reasons.append(f"severity {severity.lower()}")
        return Tier.NO_CVE, tuple(reasons)
    reasons = []
    if kev is not None:
        reasons.append(f"on KEV since {kev.added}" + (", used in ransomware" if kev.ransomware else ""))
    elif not enrichment.kev_checked:
        reasons.append("KEV not checked")
    if epss is not None:
        reasons.append(_epss_text(epss))
    elif any(c in enrichment.epss_missing for c in cves):
        reasons.append("EPSS not fetched")
    else:
        reasons.append("no EPSS score yet")
    if severity:
        reasons.append(f"severity {severity.lower()}" + (", with a fix" if severity == "CRITICAL" and fixed else ""))
    if kev is not None:
        tier = Tier.EXPLOITED
    elif (epss is not None and epss.percentile >= LIKELY_PERCENTILE) or (severity == "CRITICAL" and fixed):
        tier = Tier.LIKELY
    else:
        tier = Tier.POSSIBLE
    return tier, tuple(reasons)


def _epss_text(score: Score) -> str:
    value = "under 0.01" if score.epss < 0.01 else f"{score.epss:.2f}"
    # round() first, or 0.99 gives 1.0000000000000009 and "top 2%"
    top = max(1, math.ceil(round((1 - score.percentile) * 100, 6)))
    return f"EPSS {value}, top {top}%"


def _order(finding: Finding) -> tuple[int, bool, float, int, str, str]:
    epss = finding.epss.epss if finding.epss is not None else -1.0
    severity = SEVERITY_RANK.get(finding.severity or "", 0)
    return finding.tier, finding.dev_only, -epss, -severity, finding.package.name, finding.id
