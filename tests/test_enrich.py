import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from vuln_triage.cache import Cache
from vuln_triage.enrich import Signals, enrich
from vuln_triage.lookup import TTL
from vuln_triage.sources.epss import Epss, Score
from vuln_triage.sources.http import JsonHttp
from vuln_triage.sources.kev import Kev
from vuln_triage.sources.osv import Vuln, parse_record

DATA = Path(__file__).parent / "data"
T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
LOG4J = "CVE-2021-44228"
PHP = "CVE-2024-4577"
LODASH_CVE = "CVE-2021-23337"


def osv_record(vuln_id: str) -> Vuln:
    data = json.loads((DATA / "osv" / f"{vuln_id}.json").read_text(encoding="utf-8"))
    return parse_record(data, vuln_id)


def vuln(vuln_id: str, *aliases: str) -> Vuln:
    return Vuln(vuln_id, "2026-01-01T00:00:00Z", aliases, "", None, (), (), False)


LODASH = osv_record("GHSA-35jh-r3h4-6jhm")  # CVE-2021-23337
JINJA = osv_record("PYSEC-2021-66")  # CVE-2020-28493, also GHSA-g3rq-g295-4j3m
LOG4SHELL = vuln("GHSA-jfh8-c2jp-5v3q", LOG4J)
NO_CVE = vuln("GHSA-aaaa-bbbb-cccc", "PYSEC-2024-1")


class FakeSources:
    """FIRST and CISA answering from the recorded files, counting calls."""

    def __init__(self) -> None:
        recorded = json.loads((DATA / "epss" / "scores.json").read_text(encoding="utf-8"))
        self.scores = {row["cve"]: row for row in recorded["data"]}
        self.feed = json.loads((DATA / "kev" / "feed.json").read_text(encoding="utf-8"))
        self.asked: list[list[str]] = []
        self.feed_calls = 0
        self.first_down = False
        self.cisa_down = False

    def first(self, request: httpx.Request) -> httpx.Response:
        if self.first_down:
            return httpx.Response(503)
        cves = request.url.params["cve"].split(",")
        self.asked.append(cves)
        rows = [self.scores[c] for c in cves if c in self.scores]
        return httpx.Response(200, json={"status": "OK", "total": len(rows), "data": rows})

    def cisa(self, request: httpx.Request) -> httpx.Response:
        if self.cisa_down:
            return httpx.Response(503)
        self.feed_calls += 1
        return httpx.Response(200, json=self.feed)

    def epss(self) -> Epss:
        http = httpx.Client(base_url="https://api.first.org", transport=httpx.MockTransport(self.first))
        return Epss(JsonHttp(http, "FIRST", sleep=lambda _: None))

    def kev(self) -> Kev:
        http = httpx.Client(base_url="https://www.cisa.gov", transport=httpx.MockTransport(self.cisa))
        return Kev(JsonHttp(http, "CISA", sleep=lambda _: None))

    def run(self, vulns: list[Vuln], cache: Cache) -> Any:
        return enrich(vulns, cache, self.epss(), self.kev())


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def cache(tmp_path: Path, clock: Clock) -> Iterator[Cache]:
    with Cache(tmp_path / "cache.sqlite3", now=clock) as c:
        yield c


@pytest.fixture
def sources() -> FakeSources:
    return FakeSources()


def test_recorded_records_joined_to_recorded_scores(cache: Cache, sources: FakeSources) -> None:
    result = sources.run([LODASH, JINJA], cache)
    lodash = result.signals[LODASH.id]
    assert lodash.cves == (LODASH_CVE,)
    assert lodash.epss == Score(LODASH_CVE, 0.20608, 0.97636, "2026-12-18")
    assert lodash.kev is None
    assert result.signals[JINJA.id].epss is not None
    assert result.signals[JINJA.id].epss.percentile == 0.90091
    assert result.kev_checked is True
    assert result.kev_version == "2026.12.18"
    assert (result.kev_fetched, result.epss_oldest) == (T0, T0)
    assert result.warnings == []
    assert result.epss_missing == []


def test_kev_entry_joined_through_an_alias(cache: Cache, sources: FakeSources) -> None:
    entry = sources.run([LOG4SHELL], cache).signals[LOG4SHELL.id].kev
    assert entry is not None
    assert (entry.cve, entry.added, entry.ransomware) == (LOG4J, "2021-12-10", True)


def test_several_cves_give_the_highest_score_and_the_earliest_kev_entry(cache: Cache, sources: FakeSources) -> None:
    both = vuln("GHSA-xxxx-yyyy-zzzz", LODASH_CVE, PHP, LOG4J)
    signals = sources.run([both], cache).signals[both.id]
    assert signals.cves == (LODASH_CVE, PHP, LOG4J)
    assert signals.epss is not None
    assert signals.epss.cve == LOG4J
    assert signals.kev is not None
    assert signals.kev.cve == LOG4J  # added 2021, before CVE-2024-4577 in 2024


def test_a_cve_id_itself_counts(cache: Cache, sources: FakeSources) -> None:
    record = vuln(LOG4J, "GHSA-jfh8-c2jp-5v3q")
    assert sources.run([record], cache).signals[LOG4J].cves == (LOG4J,)


def test_record_without_a_cve(cache: Cache, sources: FakeSources) -> None:
    result = sources.run([NO_CVE, LODASH], cache)
    assert result.signals[NO_CVE.id] == Signals((), None, None)


def test_no_cves_at_all_sends_nothing(cache: Cache, sources: FakeSources) -> None:
    result = sources.run([NO_CVE], cache)
    assert sources.asked == []
    assert sources.feed_calls == 0
    assert result.signals == {NO_CVE.id: Signals((), None, None)}
    assert result.kev_checked is True
    assert result.warnings == []


def test_alias_that_only_looks_like_a_cve_is_not_sent(cache: Cache, sources: FakeSources) -> None:
    odd = vuln("GHSA-xxxx-yyyy-zzzz", "CVE-2021-44228.1", "CVE-21-1", LODASH_CVE)
    result = sources.run([odd], cache)
    assert sources.asked == [[LODASH_CVE]]
    assert result.signals[odd.id].cves == (LODASH_CVE,)


def test_each_cve_asked_once_across_records(cache: Cache, sources: FakeSources) -> None:
    sources.run([LOG4SHELL, vuln(LOG4J), LODASH, LODASH], cache)
    assert sources.asked == [[LODASH_CVE, LOG4J]]


def test_cve_first_has_no_score_for_is_an_answer(cache: Cache, sources: FakeSources, clock: Clock) -> None:
    unknown = vuln("GHSA-xxxx-yyyy-zzzz", "CVE-2099-0001")
    result = sources.run([unknown], cache)
    assert result.signals[unknown.id].epss is None
    assert result.epss_missing == []
    # Remembered, so not asked again within the day, and known offline.
    clock.now = T0 + timedelta(hours=1)
    sources.run([unknown], cache)
    assert len(sources.asked) == 1
    assert enrich([unknown], cache, None, None).epss_missing == []


def test_within_a_day_nothing_is_asked_again(cache: Cache, sources: FakeSources, clock: Clock) -> None:
    sources.run([LODASH, LOG4SHELL], cache)
    clock.now = T0 + TTL - timedelta(seconds=1)
    result = sources.run([LODASH, LOG4SHELL], cache)
    assert len(sources.asked) == 1
    assert sources.feed_calls == 1
    assert result.signals[LOG4SHELL.id].kev is not None
    assert (result.epss_oldest, result.kev_fetched) == (T0, T0)


def test_after_a_day_both_are_asked_again(cache: Cache, sources: FakeSources, clock: Clock) -> None:
    sources.run([LODASH], cache)
    clock.now = T0 + TTL
    result = sources.run([LODASH], cache)
    assert len(sources.asked) == 2
    assert sources.feed_calls == 2
    assert (result.epss_oldest, result.kev_fetched) == (T0 + TTL, T0 + TTL)


def test_only_cves_not_cached_are_asked(cache: Cache, sources: FakeSources, clock: Clock) -> None:
    sources.run([LODASH], cache)
    clock.now = T0 + timedelta(hours=1)
    result = sources.run([LODASH, LOG4SHELL], cache)
    assert sources.asked == [[LODASH_CVE], [LOG4J]]
    # The lodash score is from the first run.
    assert result.epss_oldest == T0


def test_offline_with_an_empty_cache(cache: Cache) -> None:
    result = enrich([LODASH, LOG4SHELL], cache, None, None)
    assert result.epss_missing == [LODASH_CVE, LOG4J]
    assert result.signals[LOG4SHELL.id] == Signals((LOG4J,), None, None)
    assert result.kev_checked is False
    assert result.kev_version is None
    assert result.warnings == [
        "No KEV list is available, so no finding is marked as exploited. That means unknown, not safe."
    ]


def test_offline_uses_old_data_and_says_how_old(cache: Cache, sources: FakeSources, clock: Clock) -> None:
    sources.run([LODASH, LOG4SHELL], cache)
    clock.now = T0 + timedelta(days=30)
    result = enrich([LODASH, LOG4SHELL], cache, None, None)
    assert result.signals[LOG4SHELL.id].kev is not None
    assert result.signals[LODASH.id].epss is not None
    assert (result.epss_oldest, result.kev_fetched) == (T0, T0)
    assert result.kev_checked is True
    assert result.warnings == []


def test_first_down_with_nothing_cached(cache: Cache, sources: FakeSources) -> None:
    sources.first_down = True
    result = sources.run([LODASH, LOG4SHELL], cache)
    assert result.epss_missing == [LODASH_CVE, LOG4J]
    assert result.signals[LOG4SHELL.id].epss is None
    # KEV doesn't depend on FIRST.
    assert result.signals[LOG4SHELL.id].kev is not None
    (warning,) = result.warnings
    assert warning.startswith("FIRST answered 503 for /data/v1/epss, 4 attempts")
    assert warning.endswith("Using cached EPSS scores where there are some.")


def test_first_down_falls_back_to_stale_scores(cache: Cache, sources: FakeSources, clock: Clock) -> None:
    sources.run([LODASH], cache)
    clock.now = T0 + timedelta(days=3)
    sources.first_down = True
    result = sources.run([LODASH, LOG4SHELL], cache)
    assert result.signals[LODASH.id].epss is not None
    assert result.epss_missing == [LOG4J]
    assert result.epss_oldest == T0
    assert len(result.warnings) == 1


def test_cisa_down_with_nothing_cached(cache: Cache, sources: FakeSources) -> None:
    sources.cisa_down = True
    result = sources.run([LOG4SHELL], cache)
    assert result.kev_checked is False
    assert result.signals[LOG4SHELL.id].kev is None
    assert result.signals[LOG4SHELL.id].epss is not None
    assert result.warnings[0].startswith("CISA answered 503")
    assert "unknown, not safe" in result.warnings[1]


def test_cisa_down_falls_back_to_the_old_list(cache: Cache, sources: FakeSources, clock: Clock) -> None:
    sources.run([LOG4SHELL], cache)
    clock.now = T0 + timedelta(days=2)
    sources.cisa_down = True
    result = sources.run([LOG4SHELL], cache)
    assert result.kev_checked is True
    assert result.signals[LOG4SHELL.id].kev is not None
    assert result.kev_fetched == T0
    (warning,) = result.warnings
    assert warning.endswith("Using the KEV list from 2026-12-18 10:00 UTC.")


def damage_both(path: Path) -> None:
    db = sqlite3.connect(path)
    db.execute("UPDATE epss SET epss = 'x'")
    db.execute("UPDATE kev SET catalog = 'x'")
    db.commit()
    db.close()


def test_damaged_rows_are_fetched_again_online(cache: Cache, sources: FakeSources, tmp_path: Path) -> None:
    sources.run([LOG4SHELL], cache)
    damage_both(tmp_path / "cache.sqlite3")
    result = sources.run([LOG4SHELL], cache)
    assert len(sources.asked) == 2
    assert sources.feed_calls == 2
    assert result.signals[LOG4SHELL.id].kev is not None
    assert result.signals[LOG4SHELL.id].epss is not None


def test_damaged_rows_offline_count_as_missing(cache: Cache, sources: FakeSources, tmp_path: Path) -> None:
    sources.run([LOG4SHELL], cache)
    damage_both(tmp_path / "cache.sqlite3")
    result = enrich([LOG4SHELL], cache, None, None)
    assert result.epss_missing == [LOG4J]
    assert result.kev_checked is False
