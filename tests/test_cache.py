import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from vuln_triage.cache import DEFAULT_PATH, SCHEMA_VERSION, Cache, CacheError, DamagedEntryError
from vuln_triage.parsers import Package
from vuln_triage.sources.osv import Ref

T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
PKG = Package("PyPI", "jinja2", "2.11.2")
REF = Ref("GHSA-h75v-3vvj-5mfj", "2026-01-01T00:00:00Z")


def test_new_file_gets_the_schema(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"
    Cache(path, now=lambda: T0).close()
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA user_version").fetchone() == (SCHEMA_VERSION,)
    db.close()


def test_query_round_trip_with_fetch_time(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        assert cache.get_query(PKG) is None
        cache.put_query(PKG, [REF])
        cached = cache.get_query(PKG)
    assert cached is not None
    assert cached.value == [REF]
    assert cached.fetched_at == T0


def test_query_with_no_vulnerabilities_is_cached_too(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        cache.put_query(PKG, [])
        cached = cache.get_query(PKG)
    assert cached is not None
    assert cached.value == []


def test_query_is_per_version(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        cache.put_query(PKG, [REF])
        assert cache.get_query(Package("PyPI", "jinja2", "3.1.4")) is None


def test_put_replaces(tmp_path: Path) -> None:
    times = iter([T0, T0 + timedelta(hours=2)])
    with Cache(tmp_path / "c.sqlite3", now=lambda: next(times)) as cache:
        cache.put_query(PKG, [REF])
        cache.put_query(PKG, [])
        cached = cache.get_query(PKG)
    assert cached is not None
    assert cached.value == []
    assert cached.fetched_at == T0 + timedelta(hours=2)


def test_vuln_is_returned_only_for_the_same_modified_time(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        cache.put_vuln(REF, {"id": REF.id})
        cached = cache.get_vuln(REF)
        assert cached is not None
        assert cached.value == {"id": REF.id}
        assert cache.get_vuln(Ref(REF.id, "2026-02-01T00:00:00Z")) is None
        assert cache.get_vuln(Ref("GHSA-other-0000-0000", REF.modified)) is None


def test_data_survives_reopening(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    with Cache(path, now=lambda: T0) as cache:
        cache.put_query(PKG, [REF])
    with Cache(path, now=lambda: T0) as cache:
        assert cache.get_query(PKG) is not None


def test_non_utc_clock_is_stored_as_utc(tmp_path: Path) -> None:
    local = T0.astimezone(timezone(timedelta(hours=5)))
    with Cache(tmp_path / "c.sqlite3", now=lambda: local) as cache:
        cache.put_query(PKG, [])
        cached = cache.get_query(PKG)
    assert cached is not None
    assert cached.fetched_at == T0
    assert cached.fetched_at.utcoffset() == timedelta(0)


def test_file_that_isnt_sqlite(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    path.write_bytes(b"this is not a database" * 100)
    with pytest.raises(CacheError, match="isn't a vuln-triage cache, or it's damaged"):
        Cache(path)


def test_another_programs_database(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE notes (x TEXT)")
    db.commit()
    db.close()
    with pytest.raises(CacheError, match="another version or another program"):
        Cache(path)


def test_cache_from_a_newer_version(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    db = sqlite3.connect(path)
    db.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    db.close()
    with pytest.raises(CacheError, match="another version"):
        Cache(path)


def damage(path: Path, sql: str, *args: object) -> None:
    db = sqlite3.connect(path)
    db.execute(sql, args)
    db.commit()
    db.close()


@pytest.mark.parametrize(
    "refs",
    ["not json", "{}", '[["GHSA-aaaa-aaaa-aaaa"]]', '[["GHSA-aaaa-aaaa-aaaa", 5]]', '[["../x", "t"]]', '["x"]'],
)
def test_damaged_query_rows(tmp_path: Path, refs: str) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO osv_query VALUES ('PyPI', 'jinja2', '2.11.2', ?, ?)", refs, T0.isoformat())
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_query(PKG)


@pytest.mark.parametrize("fetched_at", ["yesterday", "2026-12-18T10:00:00", ""])
def test_damaged_fetch_times(tmp_path: Path, fetched_at: str) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO osv_query VALUES ('PyPI', 'jinja2', '2.11.2', '[]', ?)", fetched_at)
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_query(PKG)


def test_fetch_time_of_the_wrong_type(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO osv_query VALUES ('PyPI', 'jinja2', '2.11.2', '[]', 5)")
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_query(PKG)


@pytest.mark.parametrize("record", ["not json", "[]", "null"])
def test_damaged_vuln_rows(tmp_path: Path, record: str) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO osv_vuln VALUES (?, ?, ?, ?)", REF.id, REF.modified, record, T0.isoformat())
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_vuln(REF)


def test_record_stored_as_a_blob_is_damaged(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO osv_vuln VALUES (?, ?, ?, ?)", REF.id, REF.modified, b"{}", T0.isoformat())
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_vuln(REF)


def test_package_names_are_bound_not_spliced(tmp_path: Path) -> None:
    sneaky = Package("npm", "x'); DROP TABLE osv_vuln; --", "1.0.0")
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        cache.put_query(sneaky, [])
        cache.put_vuln(REF, {"id": REF.id})
        assert cache.get_query(sneaky) is not None
        assert cache.get_vuln(REF) is not None


def test_missing_folders_are_created(tmp_path: Path) -> None:
    path = tmp_path / "data" / "nested" / "cache.sqlite3"
    Cache(path).close()
    assert path.is_file()


def test_default_path_is_in_a_git_ignored_folder() -> None:
    ignored = (Path(__file__).parents[1] / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert not DEFAULT_PATH.is_absolute()
    assert f"/{DEFAULT_PATH.parts[0]}/" in ignored
