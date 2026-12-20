"""What the evaluation measures on one ranked scan. Pure functions, so they test without the network.

The "severity-only" order is what a team gets from sorting by the advisory's severity: critical, high,
moderate, low, unknown, with ties broken by package name and advisory id so the result is repeatable.
"""

import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from vuln_triage.notes import Note
from vuln_triage.rank import SEVERITY_RANK, Finding, Tier

URGENT = (Tier.EXPLOITED, Tier.LIKELY)
HIGH = ("CRITICAL", "HIGH")


@dataclass(frozen=True)
class Counts:
    findings: int
    packages: int  # packages with at least one finding
    by_tier: dict[str, int]
    kev: int
    critical_or_high: int


@dataclass(frozen=True)
class Comparison:
    urgent: int  # findings in the exploited or likely tier
    # How far down the severity-only list you read before you've seen every urgent finding; 0 when there are none.
    severity_depth: int
    # Each KEV finding's place in the severity-only list (in this tool's order it is always in the first rows).
    kev_places: tuple[int, ...]
    top10_shared: int  # findings in the first ten of both orders
    high_not_urgent: int  # critical or high, but neither on KEV nor likely to be exploited
    urgent_not_high: int  # urgent, but moderate, low or no severity, so sorted down by severity alone


def counts(findings: Sequence[Finding]) -> Counts:
    tiers = Counter(f.tier.name.lower() for f in findings)
    return Counts(
        findings=len(findings),
        packages=len({f.package for f in findings}),
        by_tier={t.name.lower(): tiers[t.name.lower()] for t in Tier},
        kev=sum(f.kev is not None for f in findings),
        critical_or_high=sum(f.severity in HIGH for f in findings),
    )


def severity_order(findings: Sequence[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity or "", 0), f.package.name, f.id))


def compare(findings: Sequence[Finding]) -> Comparison:
    """findings in this tool's order, as rank() returns them."""
    by_severity = severity_order(findings)
    place = {id(f): n for n, f in enumerate(by_severity, 1)}
    urgent = [f for f in findings if f.tier in URGENT]
    return Comparison(
        urgent=len(urgent),
        severity_depth=max((place[id(f)] for f in urgent), default=0),
        kev_places=tuple(place[id(f)] for f in findings if f.kev is not None),
        top10_shared=len({id(f) for f in findings[:10]} & {id(f) for f in by_severity[:10]}),
        high_not_urgent=sum(f.severity in HIGH and f.tier not in URGENT for f in findings),
        urgent_not_high=sum(f.tier in URGENT and f.severity not in HIGH for f in findings),
    )


# The check's reasons name the offending id or version; grouped, they say what kind of mistake it was.
_REASON_GROUPS = (
    (re.compile(r"^names version "), "names a version that isn't in the advisory data"),
    (re.compile(r"^names "), "names an id that isn't this finding's"),
)


def reason_group(reason: str) -> str:
    for pattern, group in _REASON_GROUPS:
        if pattern.match(reason):
            return group
    return reason


def note_results(notes: Sequence[Note]) -> tuple[int, int, dict[str, int]]:
    """(asked, passed, why the rest failed). A note counts as asked when the model was tried for it."""
    asked = [n for n in notes if n.source == "model" or n.rejected is not None]
    passed = sum(n.source == "model" for n in asked)
    reasons = Counter(reason_group(n.rejected) for n in asked if n.rejected is not None)
    return len(asked), passed, dict(reasons.most_common())
