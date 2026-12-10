"""Persistent storage of cached answers.

``Store`` is the interface the rest of sourcecache uses; ``SQLiteStore`` is the
implementation for now. A PostgreSQL 17 implementation can be added behind the
same interface: the schema below maps one-to-one (BLOB -> bytea, REAL epoch
seconds -> timestamptz, TEXT JSON -> jsonb).

Expired answers are never returned, whatever their age: ``get`` filters on
``expires_at``, and ``prune`` deletes them in batches so the file does not grow
without bound.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Protocol

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache_entry (
    key         BLOB PRIMARY KEY,   -- sha256 of the normalised request
    source      TEXT NOT NULL,      -- source name from the configuration (crtsh, rdap_domain, whois, ...)
    host        TEXT NOT NULL,      -- upstream host that answered
    request     TEXT NOT NULL,      -- normalised URL or whois://server/query, for people and purges
    status      INTEGER NOT NULL,
    headers     TEXT NOT NULL,      -- JSON list of [name, value]
    body        BLOB NOT NULL,
    encoding    TEXT NOT NULL,      -- identity | zlib
    size        INTEGER NOT NULL,   -- body size before compression
    negative    INTEGER NOT NULL DEFAULT 0,
    fetched_at  REAL NOT NULL,      -- unix time
    expires_at  REAL NOT NULL,      -- never served at or after this time; pruned soon after
    hits        INTEGER NOT NULL DEFAULT 0,
    last_hit_at REAL
);
CREATE INDEX IF NOT EXISTS cache_entry_expires ON cache_entry (expires_at);
CREATE INDEX IF NOT EXISTS cache_entry_source ON cache_entry (source);
CREATE INDEX IF NOT EXISTS cache_entry_host ON cache_entry (host);
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

COMPRESS_MIN = 1024


@dataclass
class Entry:
    key: bytes
    source: str
    host: str
    request: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    fetched_at: float
    expires_at: float
    negative: bool = False
    hits: int = 0

    @property
    def age(self) -> float:
        return max(0.0, time.time() - self.fetched_at)

    @property
    def remaining(self) -> float:
        return max(0.0, self.expires_at - time.time())


@dataclass
class SourceStats:
    entries: int = 0
    bytes_stored: int = 0
    bytes_raw: int = 0
    hits: int = 0
    expired_unpruned: int = 0


class Store(Protocol):
    async def get(self, key: bytes, now: float | None = None) -> Entry | None: ...
    async def put(self, entry: Entry) -> None: ...
    async def prune(self, now: float | None = None) -> int: ...
    async def purge(self, *, source: str | None = None, host: str | None = None,
                    key: bytes | None = None, everything: bool = False) -> int: ...
    async def stats(self) -> dict[str, SourceStats]: ...
    async def flush_hits(self) -> None: ...
    async def fetched_at(self, key: bytes) -> float | None: ...
    async def load_rests(self) -> list[list]: ...
    async def save_rests(self, rests: list[list]) -> None: ...
    async def close(self) -> None: ...


def _encode(body: bytes) -> tuple[bytes, str]:
    if len(body) >= COMPRESS_MIN:
        packed = zlib.compress(body, 6)
        if len(packed) < len(body) * 0.9:
            return packed, "zlib"
    return body, "identity"


def _decode(body: bytes, encoding: str) -> bytes:
    return zlib.decompress(body) if encoding == "zlib" else body


@dataclass
class SQLiteStore:
    """SQLite in WAL mode. All access runs on one worker thread, off the event loop."""

    path: str
    prune_batch: int = 2000
    _pool: ThreadPoolExecutor = field(default_factory=lambda: ThreadPoolExecutor(1, thread_name_prefix="sqlite"))
    _db: sqlite3.Connection | None = None
    _hits: dict[bytes, int] = field(default_factory=dict)
    _last_hit: dict[bytes, float] = field(default_factory=dict)

    # -- plumbing --------------------------------------------------------------------
    async def _run(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(self._pool, fn, *args)

    def _conn(self) -> sqlite3.Connection:
        if self._db is None:
            db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA busy_timeout=30000")
            db.executescript(SCHEMA)
            row = db.execute("SELECT value FROM meta WHERE name='schema_version'").fetchone()
            if row is None:
                db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            elif int(row[0]) > SCHEMA_VERSION:
                raise RuntimeError(f"{self.path}: schema version {row[0]} is newer than this sourcecache ({SCHEMA_VERSION})")
            self._db = db
        return self._db

    async def open(self) -> "SQLiteStore":
        await self._run(self._conn)
        return self

    # -- interface ---------------------------------------------------------------------
    async def get(self, key: bytes, now: float | None = None) -> Entry | None:
        now = time.time() if now is None else now

        def q() -> Entry | None:
            row = self._conn().execute(
                "SELECT source, host, request, status, headers, body, encoding, fetched_at, expires_at, negative, hits"
                " FROM cache_entry WHERE key = ? AND expires_at > ?", (key, now)).fetchone()
            if row is None:
                return None
            return Entry(key, row[0], row[1], row[2], row[3], [tuple(h) for h in json.loads(row[4])],
                         _decode(row[5], row[6]), row[7], row[8], bool(row[9]), row[10])

        entry = await self._run(q)
        if entry is not None:
            self._hits[key] = self._hits.get(key, 0) + 1
            self._last_hit[key] = now
        return entry

    async def put(self, e: Entry) -> None:
        body, enc = _encode(e.body)

        def w() -> None:
            self._conn().execute(
                "INSERT INTO cache_entry (key, source, host, request, status, headers, body, encoding, size,"
                " negative, fetched_at, expires_at, hits) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)"
                " ON CONFLICT(key) DO UPDATE SET source=excluded.source, host=excluded.host,"
                " request=excluded.request, status=excluded.status, headers=excluded.headers, body=excluded.body,"
                " encoding=excluded.encoding, size=excluded.size, negative=excluded.negative,"
                " fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
                (e.key, e.source, e.host, e.request, e.status, json.dumps(e.headers), body, enc, len(e.body),
                 int(e.negative), e.fetched_at, e.expires_at))

        await self._run(w)

    async def prune(self, now: float | None = None) -> int:
        """Delete every expired answer, in batches so readers are not blocked for long."""
        now = time.time() if now is None else now

        def d() -> int:
            db = self._conn()
            total = 0
            while True:
                cur = db.execute(
                    "DELETE FROM cache_entry WHERE rowid IN"
                    " (SELECT rowid FROM cache_entry WHERE expires_at <= ? LIMIT ?)", (now, self.prune_batch))
                total += cur.rowcount
                if cur.rowcount < self.prune_batch:
                    break
            if total:
                db.execute("PRAGMA wal_checkpoint(PASSIVE)")
                db.execute("PRAGMA incremental_vacuum")
            return total

        return await self._run(d)

    async def purge(self, *, source: str | None = None, host: str | None = None,
                    key: bytes | None = None, everything: bool = False) -> int:
        where, args = [], []
        if source:
            where.append("source = ?")
            args.append(source)
        if host:
            where.append("host = ?")
            args.append(host.lower())
        if key:
            where.append("key = ?")
            args.append(key)
        if not where and not everything:
            raise ValueError("purge needs a source, host or key (or everything=True)")
        sql = "DELETE FROM cache_entry" + (" WHERE " + " AND ".join(where) if where else "")
        return await self._run(lambda: self._conn().execute(sql, args).rowcount)

    async def stats(self) -> dict[str, SourceStats]:
        now = time.time()

        def s() -> dict[str, SourceStats]:
            out: dict[str, SourceStats] = {}
            for src, n, stored, raw, hits, expired in self._conn().execute(
                    "SELECT source, COUNT(*), SUM(LENGTH(body)), SUM(size), SUM(hits),"
                    " SUM(expires_at <= ?) FROM cache_entry GROUP BY source", (now,)):
                out[src] = SourceStats(n, stored or 0, raw or 0, hits or 0, expired or 0)
            return out

        return await self._run(s)

    async def flush_hits(self) -> None:
        if not self._hits:
            return
        hits, last = self._hits, self._last_hit
        self._hits, self._last_hit = {}, {}

        def w() -> None:
            db = self._conn()
            db.execute("BEGIN")
            db.executemany("UPDATE cache_entry SET hits = hits + ?, last_hit_at = ? WHERE key = ?",
                           [(n, last.get(k), k) for k, n in hits.items()])
            db.execute("COMMIT")

        await self._run(w)

    async def fetched_at(self, key: bytes) -> float | None:
        """When the stored answer for ``key`` was fetched (expired or not), without counting a hit."""
        def q() -> float | None:
            row = self._conn().execute("SELECT fetched_at FROM cache_entry WHERE key = ?", (key,)).fetchone()
            return row[0] if row else None
        return await self._run(q)

    async def load_rests(self) -> list[list]:
        """Interface rests saved by the last run ([host, interface, until])."""
        def q() -> list[list]:
            row = self._conn().execute("SELECT value FROM meta WHERE name='interface_rests'").fetchone()
            try:
                return json.loads(row[0]) if row else []
            except ValueError:
                return []
        return await self._run(q)

    async def save_rests(self, rests: list[list]) -> None:
        def w() -> None:
            self._conn().execute("INSERT INTO meta (name, value) VALUES ('interface_rests', ?)"
                                 " ON CONFLICT(name) DO UPDATE SET value=excluded.value", (json.dumps(rests),))
            self._conn().commit()
        await self._run(w)

    async def close(self) -> None:
        try:
            await self.flush_hits()
        finally:
            def c() -> None:
                if self._db is not None:
                    self._db.close()
                    self._db = None
            await self._run(c)
            self._pool.shutdown(wait=True)
