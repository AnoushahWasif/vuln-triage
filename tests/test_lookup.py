import json
import sqlite3
import threading
import time
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from vuln_triage.cache import Cache
from vuln_triage.lookup import FETCH_WORKERS, TTL, lookup
from vuln_triage.parsers import Package
from vuln_triage.sources.http import JsonHttp
from vuln_triage.sources.osv import Osv, Ref

DATA = Path(__file__).parent / "data" / "osv"
T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
JINJA2 = Package("PyPI", "jinja2", "2.11.2")
REQUESTS = Package("PyPI", "requests", "2.32.4")
CLEAN = Package("npm", "left-pad", "1.3.0")
JINJA_ID = "GHSA-h75v-3vvj-5mfj"
PYSEC_ID = "PYSEC-2021-66"
REQUESTS_ID = "GHSA-gc5v-m9x4-r6x2"


class FakeOsv:
    """Answers from the recorded files and counts what was asked."""

    def __init__(self) -> None:
        self.calls: Counter[str] = Counter()
        self.lock = threading.Lock()
        self.down = False
        self.modified: dict[str, str] = {}
        self.records: dict[str, Any] = {
            p.stem: json.loads(p.read_text(encoding="utf-8")) for p in DATA.glob("*-*.json")
        }
        self.affects = {JINJA2: [JINJA_ID, PYSEC_ID], REQUESTS: [REQUESTS_ID], CLEAN: []}

    def handler(self, request: httpx.Request) -> httpx.Response:
        # Records are fetched from several threads at once.
        with self.lock:
            return self.answer(request)

    def answer(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        if request.url.path == "/v1/querybatch":
            self.calls["query"] += 1
            results = []
            for q in json.loads(request.content)["queries"]:
                package = Package(q["package"]["ecosystem"], q["package"]["name"], q["version"])
                ids = self.affects.get(package, [])
                results.append({"vulns": [{"id": i, "modified": self.modified_of(i)} for i in ids]})
            return httpx.Response(200, json={"results": results})
        vuln_id = request.url.path.removeprefix("/v1/vulns/")
        self.calls[vuln_id] += 1
        if vuln_id not in self.records:
            return httpx.Response(404)
        record = dict(self.records[vuln_id], modified=self.modified_of(vuln_id))
        return httpx.Response(200, json=record)

    def modified_of(self, vuln_id: str) -> str:
        return self.modified.get(vuln_id, self.records.get(vuln_id, {}).get("modified", "2026-01-01T00:00:00Z"))

    def client(self) -> Osv:
        http = httpx.Client(base_url="https://api.osv.dev", transport=httpx.MockTransport(self.handler))
        return Osv(JsonHttp(http, "OSV", sleep=lambda _: None))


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
    with Cache(tmp_path / "cache.sqlite3", now=clock) as opened:
        yield opened


@pytest.fixture
def osv() -> FakeOsv:
    return FakeOsv()


def ids(result: Any, package: Package) -> list[str]:
    return [v.id for v in result.vulns[package]]


def test_first_lookup_fetches_everything(cache: Cache, osv: FakeOsv) -> None:
    result = lookup([JINJA2, REQUESTS, CLEAN], cache, osv.client())
    assert ids(result, JINJA2) == [JINJA_ID, PYSEC_ID]
    assert ids(result, REQUESTS) == [REQUESTS_ID]
    assert result.vulns[CLEAN] == []
    assert osv.calls == Counter({"query": 1, JINJA_ID: 1, PYSEC_ID: 1, REQUESTS_ID: 1})
    assert result.oldest == T0
    assert not result.unreadable
    assert not result.not_fetched
    assert not result.warnings


def test_second_lookup_within_a_day_asks_nothing(cache: Cache, osv: FakeOsv, clock: Clock) -> None:
    lookup([JINJA2, REQUESTS], cache, osv.client())
    clock.now = T0 + TTL - timedelta(minutes=1)
    osv.calls.clear()
    result = lookup([JINJA2, REQUESTS], cache, osv.client())
    assert osv.calls == Counter()
    assert ids(result, JINJA2) == [JINJA_ID, PYSEC_ID]
    assert result.oldest == T0


def test_after_a_day_the_list_is_asked_again_but_unchanged_records_are_reused(
    cache: Cache, osv: FakeOsv, clock: Clock
) -> None:
    lookup([JINJA2], cache, osv.client())
    clock.now = T0 + TTL
    osv.calls.clear()
    result = lookup([JINJA2], cache, osv.client())
    assert osv.calls == Counter({"query": 1})
    assert ids(result, JINJA2) == [JINJA_ID, PYSEC_ID]
    # the records are copies from T0, but their modified times match the new list, so they're current
    assert result.oldest == T0 + TTL


def test_a_record_whose_modified_time_changed_is_fetched_again(cache: Cache, osv: FakeOsv, clock: Clock) -> None:
    lookup([JINJA2], cache, osv.client())
    clock.now = T0 + TTL
    osv.modified[JINJA_ID] = "2026-12-18T09:00:00Z"
    osv.calls.clear()
    result = lookup([JINJA2], cache, osv.client())
    assert osv.calls == Counter({"query": 1, JINJA_ID: 1})
    assert result.vulns[JINJA2][0].modified == "2026-12-18T09:00:00Z"


def test_a_new_vulnerability_appears_after_the_list_expires(cache: Cache, osv: FakeOsv, clock: Clock) -> None:
    lookup([REQUESTS], cache, osv.client())
    osv.affects[REQUESTS] = [REQUESTS_ID, JINJA_ID]
    clock.now = T0 + timedelta(hours=1)
    assert ids(lookup([REQUESTS], cache, osv.client()), REQUESTS) == [REQUESTS_ID]
    clock.now = T0 + TTL
    assert ids(lookup([REQUESTS], cache, osv.client()), REQUESTS) == [REQUESTS_ID, JINJA_ID]


def test_a_record_shared_by_two_packages_is_fetched_once(cache: Cache, osv: FakeOsv) -> None:
    other = Package("PyPI", "jinja2", "2.10.0")
    osv.affects[other] = [JINJA_ID]
    result = lookup([JINJA2, other], cache, osv.client())
    assert osv.calls[JINJA_ID] == 1
    assert ids(result, other) == [JINJA_ID]


def test_duplicate_packages_are_looked_up_once(cache: Cache, osv: FakeOsv) -> None:
    result = lookup([JINJA2, JINJA2], cache, osv.client())
    assert list(result.vulns) == [JINJA2]


def test_record_osv_no_longer_has_is_listed(cache: Cache, osv: FakeOsv) -> None:
    osv.affects[CLEAN] = ["GHSA-gone-gone-gone"]
    result = lookup([CLEAN], cache, osv.client())
    assert result.vulns[CLEAN] == []
    (missing,) = result.unreadable
    assert (missing.package, missing.id, missing.reason) == (
        CLEAN,
        "GHSA-gone-gone-gone",
        "OSV no longer has this record",
    )


def test_record_that_cant_be_parsed_is_listed_not_dropped(cache: Cache, osv: FakeOsv) -> None:
    osv.records[REQUESTS_ID] = dict(osv.records[REQUESTS_ID], aliases="CVE-1")
    result = lookup([REQUESTS], cache, osv.client())
    assert result.vulns[REQUESTS] == []
    assert result.unreadable[0].reason == "the record can't be read: aliases isn't a list of ids"


# offline


def test_offline_with_an_empty_cache(cache: Cache) -> None:
    result = lookup([JINJA2, CLEAN], cache, None)
    assert result.not_fetched == [JINJA2, CLEAN]
    assert result.vulns == {}
    assert result.oldest is None


def test_offline_uses_old_data_and_says_how_old(cache: Cache, osv: FakeOsv, clock: Clock) -> None:
    lookup([JINJA2], cache, osv.client())
    clock.now = T0 + timedelta(days=30)
    result = lookup([JINJA2, REQUESTS], cache, None)
    assert ids(result, JINJA2) == [JINJA_ID, PYSEC_ID]
    assert result.not_fetched == [REQUESTS]
    assert result.oldest == T0


def test_offline_record_missing_from_the_cache(cache: Cache, clock: Clock) -> None:
    cache.put_query(JINJA2, [Ref(JINJA_ID, "2026-01-01T00:00:00Z")])
    result = lookup([JINJA2], cache, None)
    assert result.unreadable[0].reason == "not in the cache"


def corrupt(cache_path: Path, sql: str, *args: str) -> None:
    db = sqlite3.connect(cache_path)
    db.execute(sql, args)
    db.commit()
    db.close()


def test_damaged_rows_are_fetched_again_online(tmp_path: Path, osv: FakeOsv, clock: Clock) -> None:
    path = tmp_path / "cache.sqlite3"
    with Cache(path, now=clock) as cache:
        lookup([JINJA2], cache, osv.client())
    corrupt(path, "UPDATE osv_query SET refs = 'garbage'")
    corrupt(path, "UPDATE osv_vuln SET record = 'garbage' WHERE id = ?", JINJA_ID)
    osv.calls.clear()
    with Cache(path, now=clock) as cache:
        result = lookup([JINJA2], cache, osv.client())
    assert osv.calls == Counter({"query": 1, JINJA_ID: 1})
    assert ids(result, JINJA2) == [JINJA_ID, PYSEC_ID]


def test_damaged_rows_offline_are_reported(tmp_path: Path, osv: FakeOsv, clock: Clock) -> None:
    path = tmp_path / "cache.sqlite3"
    with Cache(path, now=clock) as cache:
        lookup([JINJA2, REQUESTS], cache, osv.client())
    corrupt(path, "UPDATE osv_query SET refs = 'garbage' WHERE name = 'requests'")
    corrupt(path, "UPDATE osv_vuln SET record = 'garbage' WHERE id = ?", JINJA_ID)
    with Cache(path, now=clock) as cache:
        result = lookup([JINJA2, REQUESTS], cache, None)
    assert result.not_fetched == [REQUESTS]
    assert [(u.id, u.reason) for u in result.unreadable] == [(JINJA_ID, "its cache entry is damaged")]
    assert ids(result, JINJA2) == [PYSEC_ID]


# OSV down


def test_osv_down_with_no_cache(cache: Cache, osv: FakeOsv) -> None:
    osv.down = True
    result = lookup([JINJA2], cache, osv.client())
    assert result.not_fetched == [JINJA2]
    assert result.warnings == [
        "OSV answered 503 for /v1/querybatch, 4 attempts. Using cached data where there is some."
    ]


def test_osv_down_falls_back_to_stale_data(cache: Cache, osv: FakeOsv, clock: Clock) -> None:
    lookup([JINJA2], cache, osv.client())
    clock.now = T0 + timedelta(days=3)
    osv.down = True
    result = lookup([JINJA2, REQUESTS], cache, osv.client())
    assert ids(result, JINJA2) == [JINJA_ID, PYSEC_ID]
    assert result.not_fetched == [REQUESTS]
    assert result.oldest == T0
    assert len(result.warnings) == 1


def test_osv_failing_on_one_record_lists_it(cache: Cache, osv: FakeOsv) -> None:
    def flaky(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(PYSEC_ID):
            return httpx.Response(500)
        return osv.handler(request)

    http = httpx.Client(base_url="https://api.osv.dev", transport=httpx.MockTransport(flaky))
    result = lookup([JINJA2], cache, Osv(JsonHttp(http, "OSV", sleep=lambda _: None)))
    assert ids(result, JINJA2) == [JINJA_ID]
    assert [(u.id, u.reason) for u in result.unreadable] == [
        (PYSEC_ID, f"OSV answered 500 for /v1/vulns/{PYSEC_ID}, 4 attempts")
    ]


def test_records_are_fetched_at_the_same_time(cache: Cache, osv: FakeOsv) -> None:
    # Both record requests must be in flight together to get past the barrier; fetched one
    # after the other, the first would wait the full timeout and fail.
    barrier = threading.Barrier(2, timeout=5)

    def together(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/v1/vulns/"):
            barrier.wait()
        return osv.handler(request)

    http = httpx.Client(base_url="https://api.osv.dev", transport=httpx.MockTransport(together))
    result = lookup([JINJA2], cache, Osv(JsonHttp(http, "OSV", sleep=lambda _: None)))
    assert ids(result, JINJA2) == [JINJA_ID, PYSEC_ID]
    assert result.unreadable == []


def test_no_more_than_the_worker_limit_in_flight(cache: Cache, osv: FakeOsv) -> None:
    many = [f"GHSA-test-{n:04d}-xxxx" for n in range(3 * FETCH_WORKERS)]
    osv.affects[CLEAN] = many
    in_flight = 0
    peak = 0
    count = threading.Lock()

    def slow(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        if request.url.path.startswith("/v1/vulns/"):
            with count:
                in_flight += 1
                peak = max(peak, in_flight)
            time.sleep(0.02)
            with count:
                in_flight -= 1
        return osv.handler(request)

    http = httpx.Client(base_url="https://api.osv.dev", transport=httpx.MockTransport(slow))
    result = lookup([CLEAN], cache, Osv(JsonHttp(http, "OSV", sleep=lambda _: None)))
    assert 1 < peak <= FETCH_WORKERS
    # Unknown to the fake, so each comes back as gone, in the order OSV listed them.
    assert [u.id for u in result.unreadable] == many
    assert {u.reason for u in result.unreadable} == {"OSV no longer has this record"}
