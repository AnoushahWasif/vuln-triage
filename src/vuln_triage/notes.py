"""A short plain-language note per finding (ARCHITECTURE, The LLM note).

The facts a note may use come only from the finding. A model's note has to pass check() before it's
shown, or the template note is used instead. Neither ever changes the ranking.
"""

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from vuln_triage.rank import Finding

MAX_CHARS = 600
MAX_SUMMARY = 200

# CVE-2021-44228, GHSA-35jh-r3h4-6jhm, and the PYSEC-2021-66 / RUSTSEC-2020-0071 shape.
IDS = re.compile(r"\bCVE-\d{4}-\d{4,}\b|\bGHSA(?:-[0-9a-z]{4}){3}\b|\b[A-Z][A-Z0-9]+-\d{4}-\d+\b", re.IGNORECASE)
# Two or more dot-separated numbers, with an optional pre-release or local tag: 2.20.0, 1.0rc1, 2.0.0-beta.1.
VERSIONS = re.compile(r"(?<![\w.])v?(\d+(?:\.\d+)+(?:[-+.]?[A-Za-z0-9]+)*)")
# Only scheme or www links: a bare "socket.io" is a package name, not a link.
LINK = re.compile(r"https?:|://|www\.", re.IGNORECASE)
MARKUP = set("`*#[]<>|")


@dataclass(frozen=True)
class Note:
    text: str
    source: Literal["model", "template"]
    # Why the model's note wasn't used, when one was asked for; kept for the evaluation.
    rejected: str | None = None


def clean(text: str, limit: int) -> str:
    """Third-party text on one line: no control characters, whitespace collapsed, cut at a word."""
    text = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in text)
    text = " ".join(text.split()).rstrip(".")
    if len(text) <= limit:
        return text
    if limit < 4:
        return ""
    return text[: limit - 3].rsplit(" ", 1)[0] + "..."


def facts(finding: Finding) -> list[str]:
    """The finding as plain lines: what a model is shown, and all a note may mention."""
    package = finding.package
    lines = [
        f"package: {package.name} {package.version} ({package.ecosystem})",
        f"advisory ids: {', '.join(finding.ids)}",
        f"CVE ids: {', '.join(finding.cves) or 'none'}",
        f"summary: {clean(finding.summary, MAX_SUMMARY) or 'none given'}",
        f"severity: {(finding.severity or 'unknown').lower()}",
        f"priority: {finding.tier.label} ({'; '.join(finding.reasons)})",
        f"fixed in: {finding.fixed}" if finding.fixed else "fixed in: no fixed version known",
    ]
    if finding.kev is not None:
        lines.append("exploited: CISA lists it as exploited in the wild")
    return lines


def template(finding: Finding) -> Note:
    package = finding.package
    also = [c for c in finding.cves if c != finding.id]
    what = f"{package.name} {package.version} has {finding.id}" + (f" ({', '.join(also)})" if also else "")
    if finding.kev is not None:
        risk = f"CISA lists it as exploited in the wild, on KEV since {finding.kev.added}."
    else:
        risk = f"Priority {finding.tier.label.lower()}: {'; '.join(finding.reasons)}."
    action = f"Upgrade to {finding.fixed}." if finding.fixed else "No fixed version is known; check the advisory."
    room = MAX_CHARS - len(f"{what}: . {risk} {action}")
    summary = clean(finding.summary, max(0, min(MAX_SUMMARY, room)))
    text = f"{what}: {summary}. {risk} {action}" if summary else f"{what}. {risk} {action}"
    return Note(text[:MAX_CHARS], "template")


def check(text: str, finding: Finding) -> str | None:
    """Why a model's note can't be shown, or None if it can."""
    return next(_problems(text, finding), None)


def _problems(text: str, finding: Finding) -> Iterator[str]:
    if not text.strip():
        yield "empty"
    if len(text) > MAX_CHARS:
        yield f"over {MAX_CHARS} characters"
    if any(unicodedata.category(c)[0] == "C" for c in text):
        yield "line breaks or control characters"
    if LINK.search(text):
        yield "contains a link"
    if MARKUP & set(text):
        yield "contains markdown or markup"
    known_ids = {i.upper() for i in (*finding.ids, *finding.cves)}
    for found in IDS.findall(text):
        if found.upper() not in known_ids:
            yield f"names {found}, which isn't one of this finding's ids"
    known_versions = {v for line in facts(finding) for v in VERSIONS.findall(IDS.sub(" ", line))}
    for found in VERSIONS.findall(IDS.sub(" ", text)):
        if found not in known_versions:
            yield f"names version {found}, which isn't in the advisory data"
