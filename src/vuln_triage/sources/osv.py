"""OSV.dev: which vulnerabilities affect each package, and the details of each one.

Two steps, as the API is built for: POST /v1/querybatch gives only ids and modified times for up
to 1,000 packages at once, then GET /v1/vulns/{id} gives each record. Records are cached by the
caller, keyed by id and modified time, so an unchanged record is never fetched twice.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote

from vuln_triage.parsers import Package, pypi_name
from vuln_triage.sources.http import JsonHttp, SourceError

API = "https://api.osv.dev"
BATCH = 1000
# A package with more pages of results than this is a broken or hostile answer, not a real one.
MAX_PAGES = 50
MAX_SUMMARY = 300

# OSV ids: GHSA-xxxx-xxxx-xxxx, PYSEC-2021-66, CVE-2024-1234, RHSA-2023:1234 and the like. Checked
# before an id from a response goes into a URL path.
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{2,99}")
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")
# Version ranges in a package's own scheme. GIT ranges are commit hashes, so they say nothing about
# which release fixes it.
VERSION_RANGES = ("ECOSYSTEM", "SEMVER")
EVENTS = ("introduced", "fixed", "last_affected", "limit")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


@dataclass(frozen=True)
class Ref:
    """One entry from querybatch: enough to know whether a cached record is still current."""

    id: str
    modified: str


@dataclass(frozen=True)
class Affected:
    ecosystem: str
    name: str
    # (event, version) in the order OSV gives them, e.g. ("introduced", "0"), ("fixed", "3.1.4")
    events: tuple[tuple[str, str], ...]

    def matches(self, package: Package) -> bool:
        if self.ecosystem != package.ecosystem:
            return False
        if package.ecosystem == "PyPI":
            return pypi_name(self.name) == pypi_name(package.name)
        return self.name == package.name

    @property
    def fixed(self) -> tuple[str, ...]:
        return tuple(version for event, version in self.events if event == "fixed")


@dataclass(frozen=True)
class Vuln:
    id: str
    modified: str
    aliases: tuple[str, ...]
    summary: str
    severity: str | None  # one of SEVERITIES, from database_specific; None when OSV has none
    cvss: tuple[str, ...]  # vector strings, kept for display
    affected: tuple[Affected, ...]
    withdrawn: bool

    @property
    def cves(self) -> tuple[str, ...]:
        return tuple(a for a in (self.id, *self.aliases) if a.startswith("CVE-"))

    def affecting(self, package: Package) -> tuple[Affected, ...]:
        return tuple(a for a in self.affected if a.matches(package))


class RecordError(ValueError):
    """A record that can't be used. The id is still reported, so nothing is dropped silently."""


class Osv:
    def __init__(self, http: JsonHttp) -> None:
        self._http = http

    def query(self, packages: Sequence[Package]) -> dict[Package, list[Ref]]:
        """Ids and modified times of the vulnerabilities affecting each package."""
        found: dict[Package, list[Ref]] = {p: [] for p in packages}
        pending: list[tuple[Package, str | None]] = [(p, None) for p in found]
        rounds = 0
        while pending:
            rounds += 1
            if rounds > MAX_PAGES:
                raise SourceError("OSV kept sending more pages; giving up")
            next_round: list[tuple[Package, str | None]] = []
            for start in range(0, len(pending), BATCH):
                chunk = pending[start : start + BATCH]
                results = self._batch(chunk)
                for (package, _), result in zip(chunk, results, strict=True):
                    refs, token = _parse_result(result)
                    # The same id can come back twice, for example on two pages.
                    found[package].extend(r for r in refs if r not in found[package])
                    if token is not None:
                        next_round.append((package, token))
            pending = next_round
        return found

    def record(self, vuln_id: str) -> dict[str, Any] | None:
        """The raw record, or None if OSV no longer has it."""
        if not ID.fullmatch(vuln_id):
            raise SourceError("OSV gave an id in an unexpected form")
        data = self._http.get(f"/v1/vulns/{quote(vuln_id, safe='')}")
        if data is not None and not isinstance(data, dict):
            raise SourceError(f"OSV sent something other than a record for {vuln_id}")
        return data

    def _batch(self, chunk: Sequence[tuple[Package, str | None]]) -> list[Any]:
        queries = []
        for package, token in chunk:
            query: dict[str, Any] = {
                "package": {"ecosystem": package.ecosystem, "name": package.name},
                "version": package.version,
            }
            if token is not None:
                query["page_token"] = token
            queries.append(query)
        answer = self._http.post("/v1/querybatch", {"queries": queries})
        results = answer.get("results") if isinstance(answer, dict) else None
        if not isinstance(results, list) or len(results) != len(chunk):
            raise SourceError(f"OSV answered {len(chunk)} queries with something else")
        return results


def _parse_result(result: Any) -> tuple[list[Ref], str | None]:
    if not isinstance(result, dict):
        raise SourceError("OSV sent a query result that isn't an object")
    vulns = result.get("vulns", [])
    token = result.get("next_page_token")
    if not isinstance(vulns, list) or (token is not None and not isinstance(token, str)):
        raise SourceError("OSV sent a query result in an unexpected shape")
    refs = []
    for item in vulns:
        if not isinstance(item, dict):
            raise SourceError("OSV sent a vulnerability entry that isn't an object")
        vuln_id, modified = item.get("id"), item.get("modified")
        if not isinstance(vuln_id, str) or not ID.fullmatch(vuln_id):
            raise SourceError("OSV gave an id in an unexpected form")
        if not isinstance(modified, str):
            raise SourceError(f"OSV gave no modified time for {vuln_id}")
        refs.append(Ref(vuln_id, modified))
    return refs, token or None


def parse_record(data: dict[str, Any], expected_id: str) -> Vuln:
    """Keep what ranking and the note need. Unknown fields are ignored; wrong types are an error."""
    if data.get("id") != expected_id:
        raise RecordError("OSV returned a different record than the one asked for")
    modified = _text(data, "modified")
    try:
        datetime.fromisoformat(modified)
    except ValueError:
        raise RecordError("modified isn't a date") from None
    aliases = data.get("aliases", [])
    if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
        raise RecordError("aliases isn't a list of ids")
    return Vuln(
        id=expected_id,
        modified=modified,
        aliases=tuple(a for a in aliases if ID.fullmatch(a)),
        summary=_summary(data),
        severity=_severity(data),
        cvss=_cvss(data),
        affected=tuple(_affected(item) for item in _list(data, "affected")),
        withdrawn="withdrawn" in data,
    )


def _text(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise RecordError(f"{key} is missing or isn't text")
    return value


def _list(data: dict[str, Any], key: str) -> list[Any]:
    value = data.get(key, [])
    if not isinstance(value, list):
        raise RecordError(f"{key} isn't a list")
    return value


def _summary(data: dict[str, Any]) -> str:
    # Advisory text is written by third parties: control characters (terminal escapes) go, and it's
    # kept short. It's still untrusted text wherever it's shown or sent.
    for key in ("summary", "details"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            line = _CONTROL.sub(" ", value.strip().splitlines()[0]).strip()
            return line if len(line) <= MAX_SUMMARY else line[: MAX_SUMMARY - 1] + "…"
    return ""


def _severity(data: dict[str, Any]) -> str | None:
    specific = data.get("database_specific")
    value = specific.get("severity") if isinstance(specific, dict) else None
    if isinstance(value, str) and value.upper() in SEVERITIES:
        return value.upper()
    return None


def _cvss(data: dict[str, Any]) -> tuple[str, ...]:
    vectors = []
    for item in _list(data, "severity"):
        if not isinstance(item, dict):
            raise RecordError("severity has an entry that isn't an object")
        kind, score = item.get("type"), item.get("score")
        if isinstance(kind, str) and kind.startswith("CVSS_") and isinstance(score, str):
            vectors.append(score)
    return tuple(vectors)


def _affected(item: Any) -> Affected:
    if not isinstance(item, dict) or not isinstance(item.get("package"), dict):
        raise RecordError("affected has an entry without a package")
    package = item["package"]
    ecosystem, name = package.get("ecosystem"), package.get("name")
    if not isinstance(ecosystem, str) or not isinstance(name, str):
        raise RecordError("affected has a package without an ecosystem and name")
    events: list[tuple[str, str]] = []
    for version_range in _list(item, "ranges"):
        if not isinstance(version_range, dict):
            raise RecordError("ranges has an entry that isn't an object")
        if version_range.get("type") not in VERSION_RANGES:
            continue
        for event in _list(version_range, "events"):
            if not isinstance(event, dict) or len(event) != 1:
                raise RecordError("a range event isn't a single key and value")
            ((kind, version),) = event.items()
            if kind not in EVENTS or not isinstance(version, str):
                raise RecordError("a range event has an unknown kind or a version that isn't text")
            events.append((kind, version))
    return Affected(ecosystem, name, tuple(events))
