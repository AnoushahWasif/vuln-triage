"""EPSS and KEV signals for each OSV record, joined through the record's CVE ids.

An OSV record is usually a GHSA or PYSEC advisory; its id and aliases give the CVE ids, and EPSS and
KEV are looked up by those. A record with several CVEs gets the highest EPSS score and the earliest
KEV entry among them.

Each source is cached and fresh for a day (lookup.TTL). If a source can't be reached, older cached
data is used with a warning. When there's no KEV catalog at all, kev_checked is False: a record with
no KEV entry then means "unknown", not "not exploited".
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from vuln_triage.cache import Cache, Cached, DamagedEntryError
from vuln_triage.lookup import TTL
from vuln_triage.sources.epss import CVE, Epss, Score
from vuln_triage.sources.http import SourceError
from vuln_triage.sources.kev import Catalog, Entry, Kev
from vuln_triage.sources.osv import Vuln


@dataclass(frozen=True)
class Signals:
    cves: tuple[str, ...]
    epss: Score | None  # the highest score among the CVEs; None if none has one
    kev: Entry | None  # the earliest KEV entry among the CVEs


@dataclass
class Enrichment:
    signals: dict[str, Signals] = field(default_factory=dict)  # by OSV id
    # True when the KEV catalog was available, or when there were no CVEs to check.
    kev_checked: bool = True
    kev_version: str | None = None
    kev_fetched: datetime | None = None
    # CVEs with no EPSS answer at all (offline and never asked, or FIRST down with nothing
    # cached). A CVE FIRST was asked about and had no score for isn't listed here.
    epss_missing: list[str] = field(default_factory=list)
    epss_oldest: datetime | None = None
    warnings: list[str] = field(default_factory=list)


def enrich(vulns: Iterable[Vuln], cache: Cache, epss: Epss | None, kev: Kev | None) -> Enrichment:
    """With epss and kev both None the enrichment is offline: only the cache is read."""
    result = Enrichment()
    cves_of = {v.id: tuple(c for c in v.cves if CVE.fullmatch(c)) for v in vulns}
    wanted = sorted({c for cves in cves_of.values() for c in cves})
    if not wanted:
        # Nothing to look up, so nothing is sent to FIRST or CISA.
        result.signals = {i: Signals((), None, None) for i in cves_of}
        return result

    scores = _scores(wanted, cache, epss, result)
    catalog = _catalog(cache, kev, result)
    entries = catalog.entries if catalog is not None else {}
    for vuln_id, cves in cves_of.items():
        found = [score for c in cves if (score := scores.get(c)) is not None]
        listed = [entries[c] for c in cves if c in entries]
        result.signals[vuln_id] = Signals(
            cves,
            max(found, key=lambda s: (s.epss, s.percentile), default=None),
            min(listed, key=lambda e: (e.added, e.cve), default=None),
        )
    return result


def _scores(wanted: list[str], cache: Cache, epss: Epss | None, result: Enrichment) -> dict[str, Score | None]:
    """A score, or None where FIRST has none. CVEs with no answer at all are left out."""
    now = cache.now()
    known: dict[str, Score | None] = {}
    stale: dict[str, Cached[Score | None]] = {}
    for cve in wanted:
        try:
            cached = cache.get_epss(cve)
        except DamagedEntryError:
            cached = None
        if cached is not None and (epss is None or now - cached.fetched_at < TTL):
            known[cve] = cached.value
            result.epss_oldest = _older(result.epss_oldest, cached.fetched_at)
        elif cached is not None:
            stale[cve] = cached
    to_ask = [c for c in wanted if c not in known]
    if epss is not None and to_ask:
        try:
            fresh = epss.scores(to_ask)
        except SourceError as e:
            result.warnings.append(f"{e}. Using cached EPSS scores where there are some.")
        else:
            cache.put_epss(to_ask, fresh)
            for cve in to_ask:
                known[cve] = fresh.get(cve)
            result.epss_oldest = _older(result.epss_oldest, now)
            return known
    for cve in to_ask:
        if cve in stale:
            known[cve] = stale[cve].value
            result.epss_oldest = _older(result.epss_oldest, stale[cve].fetched_at)
        else:
            result.epss_missing.append(cve)
    return known


def _catalog(cache: Cache, kev: Kev | None, result: Enrichment) -> Catalog | None:
    now = cache.now()
    try:
        cached = cache.get_kev()
    except DamagedEntryError:
        cached = None
    if cached is not None and (kev is None or now - cached.fetched_at < TTL):
        return _use(cached.value, cached.fetched_at, result)
    if kev is not None:
        try:
            catalog = kev.catalog()
        except SourceError as e:
            problem = str(e)
        else:
            cache.put_kev(catalog)
            return _use(catalog, now, result)
        if cached is not None:
            result.warnings.append(f"{problem}. Using the KEV list from {cached.fetched_at:%Y-%m-%d %H:%M} UTC.")
            return _use(cached.value, cached.fetched_at, result)
        result.warnings.append(f"{problem}.")
    result.kev_checked = False
    result.warnings.append(
        "No KEV list is available, so no finding is marked as exploited. That means unknown, not safe."
    )
    return None


def _use(catalog: Catalog, fetched_at: datetime, result: Enrichment) -> Catalog:
    result.kev_version = catalog.version
    result.kev_fetched = fetched_at
    return catalog


def _older(current: datetime | None, when: datetime) -> datetime | None:
    return when if current is None or when < current else current
