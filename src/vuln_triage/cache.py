"""SQLite cache for source data, each row with the time it was fetched (ARCHITECTURE decision 7).

The cache holds public advisory data plus the names and versions of the packages that were looked
up, so it says what a project depends on. It lives in the git-ignored data/ folder by default.
"""

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from vuln_triage.parsers import Package
from vuln_triage.sources import is_date
from vuln_triage.sources.epss import Score
from vuln_triage.sources.http import SourceError
from vuln_triage.sources.kev import Catalog, parse_catalog
from vuln_triage.sources.osv import ID, Ref

SCHEMA_VERSION = 2
DEFAULT_PATH = Path("data/cache.sqlite3")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS osv_query (
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    refs TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS osv_vuln (
    id TEXT PRIMARY KEY,
    modified TEXT NOT NULL,
    record TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
"""

# Added in version 2. A version 1 file gets these tables and keeps its OSV data.
_SCHEMA_2 = """
CREATE TABLE IF NOT EXISTS epss (
    cve TEXT PRIMARY KEY,
    -- All three NULL: FIRST was asked and had no score. That is an answer, unlike a missing row.
    epss REAL,
    percentile REAL,
    date TEXT,
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kev (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    catalog TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
"""
_TABLES = {1: {"osv_query", "osv_vuln"}, 2: {"osv_query", "osv_vuln", "epss", "kev"}}


class CacheError(Exception):
    """The cache file can't be used. The message is safe to show."""


class DamagedEntryError(Exception):
    """One row can't be read back. Treated as missing online, reported offline."""


@dataclass(frozen=True)
class Cached[T]:
    value: T
    fetched_at: datetime


class Cache:
    def __init__(self, path: Path | str, now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._now = now
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        try:
            self._db = sqlite3.connect(path, timeout=5.0)
        except sqlite3.Error:
            # A folder at that path, or a file SQLite isn't allowed to open.
            raise CacheError(f"{path} can't be opened as a cache file.") from None
        try:
            self._prepare()
        except sqlite3.DatabaseError:
            self._db.close()
            raise CacheError(
                f"{path} isn't a vuln-triage cache, or it's damaged. Delete it to start a new one."
            ) from None
        except CacheError:
            self._db.close()
            raise

    def _prepare(self) -> None:
        (version,) = self._db.execute("PRAGMA user_version").fetchone()
        tables = {row[0] for row in self._db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if version == 0 and not tables:
            script = _SCHEMA + _SCHEMA_2
        elif version == 1 and tables == _TABLES[1]:
            script = _SCHEMA_2
        elif version == SCHEMA_VERSION and tables == _TABLES[SCHEMA_VERSION]:
            return
        else:
            raise CacheError(
                "The cache file was made by another version or another program. Delete it to start a new one."
            )
        # executescript commits first, so the tables and the version number go in one script. IF NOT
        # EXISTS covers two processes that both saw the old version and both upgrade.
        self._db.executescript(f"BEGIN; {script} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._db.close()

    def now(self) -> datetime:
        return self._now()

    # OSV package queries

    def get_query(self, package: Package) -> Cached[list[Ref]] | None:
        row = self._db.execute(
            "SELECT refs, fetched_at FROM osv_query WHERE ecosystem = ? AND name = ? AND version = ?",
            (package.ecosystem, package.name, package.version),
        ).fetchone()
        if row is None:
            return None
        refs = _load(row[0])
        if not isinstance(refs, list) or not all(_is_ref(item) for item in refs):
            raise DamagedEntryError
        return Cached([Ref(i, m) for i, m in refs], _time(row[1]))

    def put_query(self, package: Package, refs: list[Ref]) -> None:
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO osv_query VALUES (?, ?, ?, ?, ?)",
                (
                    package.ecosystem,
                    package.name,
                    package.version,
                    json.dumps([[r.id, r.modified] for r in refs]),
                    self._stamp(),
                ),
            )

    # OSV records

    def get_vuln(self, ref: Ref) -> Cached[dict[str, Any]] | None:
        """The record if the cached copy has this modified time; None if absent or out of date."""
        row = self._db.execute("SELECT modified, record, fetched_at FROM osv_vuln WHERE id = ?", (ref.id,)).fetchone()
        if row is None or row[0] != ref.modified:
            return None
        record = _load(row[1])
        if not isinstance(record, dict):
            raise DamagedEntryError
        return Cached(record, _time(row[2]))

    def put_vuln(self, ref: Ref, record: dict[str, Any]) -> None:
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO osv_vuln VALUES (?, ?, ?, ?)",
                (ref.id, ref.modified, json.dumps(record), self._stamp()),
            )

    # EPSS scores

    def get_epss(self, cve: str) -> Cached[Score | None] | None:
        """None if FIRST was never asked; a Cached None if it was asked and had no score."""
        row = self._db.execute("SELECT epss, percentile, date, fetched_at FROM epss WHERE cve = ?", (cve,)).fetchone()
        if row is None:
            return None
        epss, percentile, day, fetched_at = row
        when = _time(fetched_at)
        if epss is None and percentile is None and day is None:
            return Cached(None, when)
        if not (_is_fraction(epss) and _is_fraction(percentile) and isinstance(day, str) and is_date(day)):
            raise DamagedEntryError
        return Cached(Score(cve, epss, percentile, day), when)

    def put_epss(self, asked: list[str], scores: dict[str, Score]) -> None:
        """One row per CVE asked, including the ones FIRST had no score for."""
        stamp = self._stamp()
        rows: list[tuple[str, float | None, float | None, str | None, str]] = []
        for cve in asked:
            score = scores.get(cve)
            if score is None:
                rows.append((cve, None, None, None, stamp))
            else:
                rows.append((cve, score.epss, score.percentile, score.date, stamp))
        with self._db:
            self._db.executemany("INSERT OR REPLACE INTO epss VALUES (?, ?, ?, ?, ?)", rows)

    # KEV catalog

    def get_kev(self) -> Cached[Catalog] | None:
        row = self._db.execute("SELECT catalog, fetched_at FROM kev").fetchone()
        if row is None:
            return None
        try:
            # Stored in the feed's own shape, so the same checks run on the way back in.
            catalog = parse_catalog(_load(row[0]))
        except SourceError:
            raise DamagedEntryError from None
        return Cached(catalog, _time(row[1]))

    def put_kev(self, catalog: Catalog) -> None:
        feed = {
            "catalogVersion": catalog.version,
            "count": len(catalog.entries),
            "vulnerabilities": [
                {
                    "cveID": e.cve,
                    "dateAdded": e.added,
                    "knownRansomwareCampaignUse": "Known" if e.ransomware else "Unknown",
                    "vulnerabilityName": e.name,
                }
                for e in catalog.entries.values()
            ],
        }
        with self._db:
            self._db.execute("INSERT OR REPLACE INTO kev VALUES (1, ?, ?)", (json.dumps(feed), self._stamp()))

    def _stamp(self) -> str:
        return self._now().astimezone(UTC).isoformat()


def _load(text: Any) -> Any:
    if not isinstance(text, str):
        raise DamagedEntryError
    try:
        return json.loads(text)
    except ValueError:
        raise DamagedEntryError from None


def _is_ref(item: Any) -> bool:
    return (
        isinstance(item, list)
        and len(item) == 2
        and all(isinstance(part, str) for part in item)
        and ID.fullmatch(item[0]) is not None
    )


def _is_fraction(value: Any) -> bool:
    return isinstance(value, float) and 0.0 <= value <= 1.0


def _time(text: Any) -> datetime:
    try:
        when = datetime.fromisoformat(text) if isinstance(text, str) else None
    except ValueError:
        when = None
    if when is None or when.tzinfo is None:
        raise DamagedEntryError
    return when
