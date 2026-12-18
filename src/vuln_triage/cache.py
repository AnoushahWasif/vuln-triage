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
from vuln_triage.sources.osv import ID, Ref

SCHEMA_VERSION = 1
DEFAULT_PATH = Path("data/cache.sqlite3")

_SCHEMA = """
CREATE TABLE osv_query (
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    refs TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name, version)
);
CREATE TABLE osv_vuln (
    id TEXT PRIMARY KEY,
    modified TEXT NOT NULL,
    record TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
"""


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
        self._db = sqlite3.connect(path, timeout=5.0)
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
            with self._db:
                self._db.executescript(_SCHEMA)
                self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        elif version != SCHEMA_VERSION or tables != {"osv_query", "osv_vuln"}:
            raise CacheError(
                "The cache file was made by another version or another program. Delete it to start a new one."
            )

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


def _time(text: Any) -> datetime:
    try:
        when = datetime.fromisoformat(text) if isinstance(text, str) else None
    except ValueError:
        when = None
    if when is None or when.tzinfo is None:
        raise DamagedEntryError
    return when
