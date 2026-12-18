"""Vulnerabilities for a package list, from the cache where it's fresh and from OSV where it isn't.

Nothing is dropped silently: a record that can't be read is listed with its id and the reason, a
package with no data in offline mode is listed as not fetched, and when OSV can't be reached the
cached data used is reported as stale (ARCHITECTURE, Denial of service row).
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from vuln_triage.cache import Cache, Cached, DamagedEntryError
from vuln_triage.parsers import Package
from vuln_triage.sources.http import SourceError
from vuln_triage.sources.osv import Osv, RecordError, Ref, Vuln, parse_record

# A package's list of vulnerabilities is asked again after this. A record is reused for as long
# as OSV reports the same modified time for it, however old the copy is.
TTL = timedelta(days=1)


@dataclass(frozen=True)
class Unreadable:
    package: Package
    id: str
    reason: str


@dataclass
class Lookup:
    vulns: dict[Package, list[Vuln]] = field(default_factory=dict)
    unreadable: list[Unreadable] = field(default_factory=list)
    not_fetched: list[Package] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # Fetch time of the oldest package list used. Records don't count: a record is only taken
    # from the cache when its modified time matches the list, so it's as current as the list.
    oldest: datetime | None = None

    def used(self, when: datetime) -> None:
        if self.oldest is None or when < self.oldest:
            self.oldest = when


def lookup(packages: Sequence[Package], cache: Cache, osv: Osv | None) -> Lookup:
    """With osv=None the lookup is offline: only the cache is read."""
    result = Lookup()
    now = cache.now()
    unique = list(dict.fromkeys(packages))
    refs, stale = _cached_lists(unique, cache, osv is None, now, result)
    if osv is not None:
        to_ask = [p for p in unique if p not in refs]
        if to_ask:
            refs.update(_ask(to_ask, osv, cache, stale, result))

    parsed: dict[Ref, Vuln | str] = {}
    for package in unique:
        if package not in refs:
            continue
        result.vulns[package] = []
        for ref in refs[package]:
            if ref not in parsed:
                parsed[ref] = _record(ref, cache, osv, result, now)
            vuln = parsed[ref]
            if isinstance(vuln, str):
                result.unreadable.append(Unreadable(package, ref.id, vuln))
            else:
                result.vulns[package].append(vuln)
    # Packages missed in both steps go in input order, whichever step missed them.
    result.not_fetched.sort(key=unique.index)
    return result


def _cached_lists(
    packages: list[Package], cache: Cache, offline: bool, now: datetime, result: Lookup
) -> tuple[dict[Package, list[Ref]], dict[Package, Cached[list[Ref]]]]:
    """Lists that can be used as they are, and expired ones to fall back on if OSV is down."""
    usable: dict[Package, list[Ref]] = {}
    stale: dict[Package, Cached[list[Ref]]] = {}
    for package in packages:
        try:
            cached = cache.get_query(package)
        except DamagedEntryError:
            cached = None
        if cached is not None and (offline or now - cached.fetched_at < TTL):
            usable[package] = cached.value
            result.used(cached.fetched_at)
        elif offline:
            result.not_fetched.append(package)
        elif cached is not None:
            stale[package] = cached
    return usable, stale


def _ask(
    packages: list[Package],
    osv: Osv,
    cache: Cache,
    stale: dict[Package, Cached[list[Ref]]],
    result: Lookup,
) -> dict[Package, list[Ref]]:
    refs: dict[Package, list[Ref]] = {}
    try:
        answers = osv.query(packages)
    except SourceError as e:
        result.warnings.append(f"{e}. Using cached data where there is some.")
        for package in packages:
            if package in stale:
                refs[package] = stale[package].value
                result.used(stale[package].fetched_at)
            else:
                result.not_fetched.append(package)
        return refs
    for package, found in answers.items():
        cache.put_query(package, found)
        refs[package] = found
        result.used(cache.now())
    return refs


def _record(ref: Ref, cache: Cache, osv: Osv | None, result: Lookup, now: datetime) -> Vuln | str:
    """The parsed record, or the reason it can't be had."""
    try:
        cached = cache.get_vuln(ref)
    except DamagedEntryError:
        cached = None
        if osv is None:
            return "its cache entry is damaged"
    if cached is not None:
        data = cached.value
    elif osv is None:
        return "not in the cache"
    else:
        try:
            fetched = osv.record(ref.id)
        except SourceError as e:
            return str(e)
        if fetched is None:
            return "OSV no longer has this record"
        cache.put_vuln(ref, fetched)
        data = fetched
        result.used(now)
    try:
        return parse_record(data, ref.id)
    except RecordError as e:
        return f"the record can't be read: {e}"
