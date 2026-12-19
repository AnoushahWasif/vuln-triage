import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from vuln_triage.cache import _SCHEMA, _SCHEMA_2, DEFAULT_PATH, SCHEMA_VERSION, Cache, CacheError, DamagedEntryError
from vuln_triage.parsers import Package
from vuln_triage.sources.epss import Score
from vuln_triage.sources.kev import Catalog, Entry
from vuln_triage.sources.osv import Ref

T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
PKG = Package("PyPI", "jinja2", "2.11.2")
REF = Ref("GHSA-h75v-3vvj-5mfj", "2026-01-01T00:00:00Z")
LOG4J = "CVE-2021-44228"
SCORE = Score(LOG4J, 0.99999, 1.0, "2026-12-18")
CATALOG = Catalog(
    "2026.12.18",
    {
        LOG4J: Entry(LOG4J, "2021-12-10", True, "Apache Log4j2 Remote Code Execution Vulnerability"),
        "CVE-2024-4577": Entry("CVE-2024-4577", "2024-06-12", False, "PHP-CGI \u00e9 argument injection"),
    },
)
# The schema as day 4 shipped it, to check an old cache is upgraded rather than refused.
SCHEMA_1 = """
CREATE TABLE osv_query (ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
    refs TEXT NOT NULL, fetched_at TEXT NOT NULL, PRIMARY KEY (ecosystem, name, version));
CREATE TABLE osv_vuln (id TEXT PRIMARY KEY, modified TEXT NOT NULL, record TEXT NOT NULL, fetched_at TEXT NOT NULL);
PRAGMA user_version = 1;
"""


def tables(path: Path) -> tuple[int, set[str]]:
    db = sqlite3.connect(path)
    (version,) = db.execute("PRAGMA user_version").fetchone()
    names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    db.close()
    return version, names


def test_new_file_gets_the_schema(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"
    Cache(path, now=lambda: T0).close()
    assert tables(path) == (SCHEMA_VERSION, {"osv_query", "osv_vuln", "epss", "kev"})


def test_version_1_cache_is_upgraded_and_keeps_its_data(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    db = sqlite3.connect(path)
    db.executescript(SCHEMA_1)
    db.execute("INSERT INTO osv_query VALUES ('PyPI', 'jinja2', '2.11.2', '[]', ?)", (T0.isoformat(),))
    db.commit()
    db.close()
    with Cache(path, now=lambda: T0) as cache:
        assert cache.get_query(PKG) is not None
        cache.put_epss([LOG4J], {LOG4J: SCORE})
    assert tables(path) == (2, {"osv_query", "osv_vuln", "epss", "kev"})
    # Opening it again doesn't try to upgrade twice.
    Cache(path).close()


def test_schema_scripts_can_run_twice(tmp_path: Path) -> None:
    # Two processes can both see an old or empty file and both run the upgrade.
    db = sqlite3.connect(tmp_path / "c.sqlite3")
    for _ in range(2):
        db.executescript(_SCHEMA + _SCHEMA_2)
    db.close()


def test_version_1_number_with_other_tables_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    damage(path, "PRAGMA user_version = 1")
    damage(path, "CREATE TABLE notes (x TEXT)")
    with pytest.raises(CacheError, match="another version or another program"):
        Cache(path)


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


def test_version_2_number_with_version_1_tables_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    db = sqlite3.connect(path)
    db.executescript(SCHEMA_1.replace("user_version = 1", "user_version = 2"))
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


# EPSS


def test_epss_never_asked_no_score_and_score_are_three_answers(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        assert cache.get_epss(LOG4J) is None
        cache.put_epss([LOG4J, "CVE-2099-0001"], {LOG4J: SCORE})
        scored = cache.get_epss(LOG4J)
        unscored = cache.get_epss("CVE-2099-0001")
    assert scored is not None
    assert scored.value == SCORE
    assert scored.fetched_at == T0
    assert unscored is not None
    assert unscored.value is None
    assert unscored.fetched_at == T0


def test_epss_put_replaces_both_ways(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        cache.put_epss([LOG4J], {})
        cache.put_epss([LOG4J], {LOG4J: SCORE})
        cached = cache.get_epss(LOG4J)
        assert cached is not None
        assert cached.value == SCORE
        cache.put_epss([LOG4J], {})
        cached = cache.get_epss(LOG4J)
        assert cached is not None
        assert cached.value is None


def test_epss_zero_and_one_survive(tmp_path: Path) -> None:
    edge = Score(LOG4J, 0.0, 1.0, "2026-12-18")
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        cache.put_epss([LOG4J], {LOG4J: edge})
        cached = cache.get_epss(LOG4J)
    assert cached is not None
    assert cached.value == edge


@pytest.mark.parametrize(
    "row",
    [
        ("half", 0.5, "2026-12-18"),
        (0.5, 1.5, "2026-12-18"),
        (-0.1, 0.5, "2026-12-18"),
        (0.5, None, "2026-12-18"),
        (None, None, "2026-12-18"),
        (0.5, 0.5, None),
        (0.5, 0.5, "2026-12-32"),
        (b"\x00", 0.5, "2026-12-18"),
    ],
)
# Text like "0.5" or an integer 1 isn't listed: the REAL column turns those into numbers on the way in.
def test_damaged_epss_rows(tmp_path: Path, row: tuple[object, object, object]) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO epss VALUES (?, ?, ?, ?, ?)", LOG4J, *row, T0.isoformat())
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_epss(LOG4J)


def test_epss_row_with_a_damaged_fetch_time(tmp_path: Path) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO epss VALUES (?, NULL, NULL, NULL, 'yesterday')", LOG4J)
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_epss(LOG4J)


# KEV


def test_kev_round_trip(tmp_path: Path) -> None:
    with Cache(tmp_path / "c.sqlite3", now=lambda: T0) as cache:
        assert cache.get_kev() is None
        cache.put_kev(CATALOG)
        cached = cache.get_kev()
    assert cached is not None
    assert cached.value == CATALOG
    assert cached.fetched_at == T0


def test_kev_keeps_one_catalog(tmp_path: Path) -> None:
    times = iter([T0, T0 + timedelta(days=1)])
    newer = Catalog("2026.12.19", {})
    with Cache(tmp_path / "c.sqlite3", now=lambda: next(times)) as cache:
        cache.put_kev(CATALOG)
        cache.put_kev(newer)
        cached = cache.get_kev()
    assert cached is not None
    assert cached.value == newer
    assert cached.fetched_at == T0 + timedelta(days=1)


@pytest.mark.parametrize(
    "catalog",
    [
        "not json",
        "[]",
        '{"catalogVersion": "x", "count": 2, "vulnerabilities": []}',
        '{"catalogVersion": "x", "count": 1, "vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2021-12-10"}]}',
    ],
)
def test_damaged_kev_row(tmp_path: Path, catalog: str) -> None:
    path = tmp_path / "c.sqlite3"
    Cache(path).close()
    damage(path, "INSERT INTO kev VALUES (1, ?, ?)", catalog, T0.isoformat())
    with Cache(path) as cache, pytest.raises(DamagedEntryError):
        cache.get_kev()


def test_a_folder_where_the_cache_file_should_be(tmp_path: Path) -> None:
    (tmp_path / "cache.sqlite3").mkdir()
    with pytest.raises(CacheError, match="can't be opened as a cache file"):
        Cache(tmp_path / "cache.sqlite3")
