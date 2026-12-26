"""One file in, everything to report out: parse, look up, enrich, rank.

The report keeps every gap found on the way (lines the parser skipped, records that couldn't be
read, packages with no data, stale sources), so whoever prints it can say what wasn't checked.
"""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import PurePath

from vuln_triage.cache import Cache
from vuln_triage.enrich import Enrichment, enrich
from vuln_triage.lookup import Lookup, lookup
from vuln_triage.notes import Note
from vuln_triage.parsers import Parsed, ParseError, cyclonedx, load_json, package_lock, requirements, spdx
from vuln_triage.parsers.toml_locks import parse_poetry, parse_uv
from vuln_triage.rank import Ranking, rank
from vuln_triage.sources import epss, kev, osv
from vuln_triage.sources.http import JsonHttp, new_client

PARSERS: dict[str, Callable[[bytes], Parsed]] = {
    "requirements": requirements.parse,
    "uv.lock": parse_uv,
    "poetry.lock": parse_poetry,
    "package-lock": package_lock.parse,
    "cyclonedx": cyclonedx.parse,
    "spdx": spdx.parse,
}
_BY_NAME = {
    "uv.lock": "uv.lock",
    "poetry.lock": "poetry.lock",
    "package-lock.json": "package-lock",
    # npm-shrinkwrap.json is a package-lock.json that gets published with the package.
    "npm-shrinkwrap.json": "package-lock",
    "bom.json": "cyclonedx",
    "bom.xml": "cyclonedx",
}
_BY_SUFFIX = {
    ".txt": "requirements",
    ".cdx.json": "cyclonedx",
    ".cdx.xml": "cyclonedx",
    ".spdx.json": "spdx",
    ".spdx.xml": "spdx",
}


@dataclass(frozen=True)
class Sources:
    osv: osv.Osv
    epss: epss.Epss
    kev: kev.Kev


@dataclass(frozen=True)
class Report:
    file: str
    input_format: str
    parsed: Parsed
    lookup: Lookup
    enrichment: Enrichment
    ranking: Ranking
    offline: bool
    notes: tuple[Note, ...] = ()  # one per finding, in the same order; empty when notes are off


@contextmanager
def open_sources() -> Iterator[Sources]:
    with new_client(osv.API) as a, new_client(epss.API) as b, new_client(kev.FEED) as c:
        yield Sources(osv.Osv(JsonHttp(a, "OSV")), epss.Epss(JsonHttp(b, "FIRST")), kev.Kev(JsonHttp(c, "CISA")))


def detect(name: str, data: bytes) -> str:
    """The input format, from the file name or, for JSON with another name, from its top-level keys."""
    base = PurePath(name.replace("\\", "/")).name.lower()
    if base in _BY_NAME:
        return _BY_NAME[base]
    for suffix, found in _BY_SUFFIX.items():
        if base.endswith(suffix):
            return found
    if base.endswith(".json"):
        document = load_json(data)
        if isinstance(document, dict):
            if document.get("bomFormat") == "CycloneDX":
                return "cyclonedx"
            if "spdxVersion" in document:
                return "spdx"
            if "lockfileVersion" in document:
                return "package-lock"
    raise ParseError(f"Can't tell what kind of file this is. Name the format: one of {', '.join(PARSERS)}")


def scan(name: str, data: bytes, cache: Cache, sources: Sources | None, input_format: str | None = None) -> Report:
    """With sources=None the scan is offline: only the cache is read and nothing is sent."""
    if input_format is not None and input_format not in PARSERS:
        raise ValueError(f"unknown input format {input_format!r}")
    chosen = input_format or detect(name, data)
    parsed = PARSERS[chosen](data)
    found = lookup(parsed.packages, cache, sources.osv if sources else None)
    records = [v for vulns in found.vulns.values() for v in vulns]
    enrichment = enrich(records, cache, sources.epss if sources else None, sources.kev if sources else None)
    ranking = rank(found.vulns, enrichment, parsed.dev_only)
    return Report(name, chosen, parsed, found, enrichment, ranking, sources is None)
