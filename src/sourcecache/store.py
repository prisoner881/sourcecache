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
JOURNAL_KEEP = 8 * 1024 * 1024  # bytes of the write-ahead journal kept between uses
PAGE_CACHE_KB = 256 * 1024  # the database pages kept in memory (SQLite's own default is 2 MB)
EVENT_DAYS = 30  # refusal events (and old availability rows) are kept this long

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
-- by source, then expiry: pruning reads only the index (a row's expiry lies behind its body, and reading
-- hundreds of thousands of them from a cold disk took minutes)
CREATE INDEX IF NOT EXISTS cache_entry_count ON cache_entry (source, expires_at, size, LENGTH(body)); -- also counts them
DROP INDEX IF EXISTS cache_entry_source_expires;
DROP INDEX IF EXISTS cache_entry_source;
CREATE INDEX IF NOT EXISTS cache_entry_host ON cache_entry (host);
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);

-- every refusal an upstream sent (rate limits, quota messages, per-IP blocks, ...)
CREATE TABLE IF NOT EXISTS rate_limit_event (
    id          INTEGER PRIMARY KEY,
    at          REAL NOT NULL,      -- unix time
    source      TEXT,               -- source name (crtsh, ...), when known
    host        TEXT NOT NULL,      -- upstream host (or crt.sh:5432, a WHOIS server)
    interface   TEXT NOT NULL,
    public_ip   TEXT,               -- the address the source saw, when known
    kind        TEXT NOT NULL,      -- http_429 | quota | blocked | home_redirect | whois | pooler_full | connect_error
    status      INTEGER,            -- HTTP status, when there was one
    detail      TEXT,               -- the start of the message
    retry_at    REAL NOT NULL,      -- when that interface may ask this host again
    retry_from  TEXT NOT NULL       -- Retry-After, x-ratelimit-reset, body (JSON), body (text), source setting, default
);
CREATE INDEX IF NOT EXISTS rate_limit_event_at ON rate_limit_event (at);
CREATE INDEX IF NOT EXISTS rate_limit_event_host ON rate_limit_event (host, public_ip);
CREATE INDEX IF NOT EXISTS rate_limit_event_rest ON rate_limit_event (at, host, status) WHERE kind = 'host_backoff';

-- when each host is expected to accept requests again from each public IP
CREATE TABLE IF NOT EXISTS availability (
    host         TEXT NOT NULL,
    ip_key       TEXT NOT NULL,     -- the public IP, or "interface:<name>" when it is not known
    interface    TEXT NOT NULL,
    source       TEXT,
    available_at REAL NOT NULL,
    reason       TEXT,
    updated_at   REAL NOT NULL,
    PRIMARY KEY (host, ip_key)
);
-- these tables hold several rows per host ever asked: start-up and every clean-up look for a few of them by time.
-- Reading them whole took minutes when the machine had just started and nothing was in memory.
CREATE INDEX IF NOT EXISTS availability_at ON availability (available_at);

-- how many requests ended how, per host, public IP and 10-minute slot (see learn.py)
CREATE TABLE IF NOT EXISTS outcome (
    host    TEXT NOT NULL,
    ip_key  TEXT NOT NULL,
    slot    INTEGER NOT NULL,      -- unix time the slot begins
    what    TEXT NOT NULL,         -- ok | limit | blocked | full | server_error | network | home | other
    n       INTEGER NOT NULL,
    PRIMARY KEY (host, ip_key, slot, what)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS outcome_slot ON outcome (slot);

-- when each host was last asked from each public IP: the rotation goes on from here after a restart
CREATE TABLE IF NOT EXISTS last_use (
    host    TEXT NOT NULL,
    ip_key  TEXT NOT NULL,
    at      REAL NOT NULL,         -- unix time
    PRIMARY KEY (host, ip_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS last_use_at ON last_use (at);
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
    async def get(self, key: bytes, now: float | None = None, stale_for: float = 0.0) -> Entry | None: ...
    async def put(self, entry: Entry) -> None: ...
    async def prune(self, now: float | None = None, keep_expired: float = 0.0,
                    keep_by_source: dict[str, float] | None = None) -> int: ...
    async def purge(self, *, source: str | None = None, host: str | None = None,
                    key: bytes | None = None, everything: bool = False) -> int: ...
    async def stats(self, hits: bool = True) -> dict[str, SourceStats]: ...
    async def flush_hits(self) -> None: ...
    async def fetched_at(self, key: bytes) -> float | None: ...
    async def get_meta(self, name: str) -> str | None: ...
    async def set_meta(self, name: str, value: str) -> None: ...
    async def record_refusal(self, event: dict) -> None: ...
    async def availability(self, now: float | None = None) -> list[dict]: ...
    async def refusals(self, since: float, limit: int = 1000) -> list[dict]: ...
    async def host_streaks(self, since: float) -> dict[str, int]: ...
    async def host_answered(self, host: str) -> None: ...
    async def add_outcomes(self, rows: list[tuple[str, str, int, str, int]]) -> None: ...
    async def outcomes(self, since: float) -> tuple[list[tuple], float]: ...
    async def set_last_use(self, rows: list[tuple[str, str, float]]) -> None: ...
    async def last_use(self) -> list[tuple[str, str, float]]: ...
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
    """SQLite in WAL mode. All access runs on one worker thread, off the event loop; reports on a second one."""

    path: str
    prune_batch: int = 200
    _pool: ThreadPoolExecutor = field(default_factory=lambda: ThreadPoolExecutor(1, thread_name_prefix="sqlite"))
    _report_db: sqlite3.Connection | None = None
    _report_pool: ThreadPoolExecutor = field(default_factory=lambda: ThreadPoolExecutor(1, thread_name_prefix="sqlite-report"))
    _db: sqlite3.Connection | None = None
    _hits: dict[bytes, int] = field(default_factory=dict)
    _last_hit: dict[bytes, float] = field(default_factory=dict)

    # -- plumbing --------------------------------------------------------------------
    async def _run(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(self._pool, fn, *args)

    async def _report(self, sql: str, args: tuple = ()) -> list[tuple]:
        """A reporting query, on a thread and a read-only connection of its own: counting every stored answer
        takes seconds, and the lookups must not wait for it."""
        def q() -> list[tuple]:
            if self._report_db is None:
                self._report_db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
                self._report_db.execute("PRAGMA query_only=ON")
            return self._report_db.execute(sql, args).fetchall()
        return await asyncio.get_running_loop().run_in_executor(self._report_pool, q)

    def _conn(self) -> sqlite3.Connection:
        if self._db is None:
            db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA busy_timeout=30000")
            # a journal that once grew is cut back: writing over old parts that are no longer in memory makes
            # the system read them from disk first, one at a time, and every lookup waits
            db.execute(f"PRAGMA journal_size_limit={JOURNAL_KEEP}")
            db.execute(f"PRAGMA cache_size=-{PAGE_CACHE_KB}")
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
    async def get(self, key: bytes, now: float | None = None, stale_for: float = 0.0) -> Entry | None:
        """The answer for key while it lives; with ``stale_for``, also one that expired at most that long ago
        (to stand in for a failed lookup: the caller tells the two apart by ``expires_at``)."""
        now = time.time() if now is None else now

        def q() -> Entry | None:
            row = self._conn().execute(
                "SELECT source, host, request, status, headers, body, encoding, fetched_at, expires_at, negative, hits"
                " FROM cache_entry WHERE key = ? AND expires_at > ?", (key, now - stale_for)).fetchone()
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

    async def prune(self, now: float | None = None, keep_expired: float = 0.0,
                    keep_by_source: dict[str, float] | None = None) -> int:
        """Delete every answer that expired more than ``keep_expired`` ago (expired answers are kept that long
        to stand in for failed lookups; ``keep_by_source`` sets another time for some sources), in batches so
        readers are not blocked for long."""
        now = time.time() if now is None else now
        own = dict(keep_by_source or {})

        def sources() -> list[str]:  # one index step per source, not a read of every entry
            db, found, last = self._conn(), [], ""
            while (row := db.execute("SELECT source FROM cache_entry WHERE source > ? ORDER BY source LIMIT 1",
                                     (last,)).fetchone()):
                last = row[0]
                found.append(last)
            return found

        def batch(source: str, before: float) -> int:
            return self._conn().execute(
                "DELETE FROM cache_entry WHERE rowid IN"
                " (SELECT rowid FROM cache_entry WHERE source = ? AND expires_at <= ? LIMIT ?)",
                (source, before, self.prune_batch)).rowcount

        def old_events(sql: str) -> None:
            self._conn().execute(sql, (now - EVENT_DAYS * 86400,))

        def tidy() -> None:
            self._conn().execute("PRAGMA wal_checkpoint(PASSIVE)")
            self._conn().execute("PRAGMA incremental_vacuum")

        # each step is a turn of its own on the database thread, so lookups get theirs in between
        total = 0
        for source in await self._run(sources):
            while True:
                n = await self._run(batch, source, now - own.get(source, keep_expired))
                total += n
                if n < self.prune_batch:
                    break
        for sql in ("DELETE FROM rate_limit_event WHERE at < ?", "DELETE FROM availability WHERE available_at < ?",
                    "DELETE FROM outcome WHERE slot < ?", "DELETE FROM last_use WHERE at < ?"):
            await self._run(old_events, sql)
        if total:
            await self._run(tidy)
        return total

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

    async def stats(self, hits: bool = True) -> dict[str, SourceStats]:
        """Per source. Without ``hits`` an index answers it; with them every stored answer is read (seconds)."""
        rows = await self._report(
            "SELECT source, COUNT(*), SUM(LENGTH(body)), SUM(size), %s, SUM(expires_at <= ?)"
            " FROM cache_entry GROUP BY source" % ("SUM(hits)" if hits else "0"), (time.time(),))
        return {src: SourceStats(n, stored or 0, raw or 0, used or 0, expired or 0)
                for src, n, stored, raw, used, expired in rows}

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

    async def record_refusal(self, e: dict) -> None:
        """One refusal: an event row, and the host's availability from that IP."""
        def w() -> None:
            db = self._conn()
            db.execute("BEGIN")
            db.execute("INSERT INTO rate_limit_event (at, source, host, interface, public_ip, kind, status, detail,"
                       " retry_at, retry_from) VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (e["at"], e.get("source"), e["host"], e["interface"], e.get("public_ip"), e["kind"],
                        e.get("status"), (e.get("detail") or "")[:300], e["retry_at"], e["retry_from"]))
            db.execute("INSERT INTO availability (host, ip_key, interface, source, available_at, reason, updated_at)"
                       " VALUES (?,?,?,?,?,?,?) ON CONFLICT(host, ip_key) DO UPDATE SET"
                       " interface=excluded.interface, source=coalesce(excluded.source, availability.source),"
                       " available_at=max(availability.available_at, excluded.available_at),"
                       " reason=excluded.reason, updated_at=excluded.updated_at",
                       (e["host"], e.get("public_ip") or f"interface:{e['interface']}", e["interface"],
                        e.get("source"), e["retry_at"], e["kind"] + (f" {e['status']}" if e.get("status") else ""),
                        e["at"]))
            db.execute("COMMIT")
        await self._run(w)

    async def availability(self, now: float | None = None) -> list[dict]:
        """Hosts that are not expected to accept requests yet from some IP (available_at in the future)."""
        now = time.time() if now is None else now

        def q() -> list[dict]:
            rows = self._conn().execute(
                "SELECT host, ip_key, interface, source, available_at, reason, updated_at FROM availability"
                " WHERE available_at > ?", (now,)).fetchall()  # sorted here: ORDER BY makes SQLite read the whole table
            return [dict(zip(("host", "ip_key", "interface", "source", "available_at", "reason", "updated_at"), r))
                    for r in sorted(rows, key=lambda r: r[:2])]
        return await self._run(q)

    async def host_streaks(self, since: float) -> dict[str, int]:
        """Per host, the latest host-wide rest's place in its run (kept in the event's status);
        hosts that have answered since are left out."""
        def q() -> dict[str, int]:
            db = self._conn()
            rows = db.execute("SELECT host, status, at FROM rate_limit_event"
                              " WHERE kind = 'host_backoff' AND at >= ? ORDER BY at", (since,)).fetchall()
            answered = {name[len("answered:"):]: float(v) for name, v in db.execute(
                "SELECT name, value FROM meta WHERE name LIKE 'answered:%'")}
            return {h: int(s or 1) for h, s, at in rows if at > answered.get(h, 0.0)}
        return await self._run(q)

    async def get_meta(self, name: str) -> str | None:
        def q() -> str | None:
            row = self._conn().execute("SELECT value FROM meta WHERE name = ?", (name,)).fetchone()
            return row[0] if row else None
        return await self._run(q)

    async def set_meta(self, name: str, value: str) -> None:
        def w() -> None:
            self._conn().execute("INSERT INTO meta (name, value) VALUES (?, ?)"
                                 " ON CONFLICT(name) DO UPDATE SET value=excluded.value", (name, value))
        await self._run(w)

    async def rdap_bodies(self, after: bytes = b"", limit: int = 2000) -> list[tuple[bytes, str, bytes]]:
        """(key, request, body) of stored RDAP domain answers and IANA bootstrap files, in key order
        after ``after``: to learn the RDAP servers they name (rdapbases)."""
        def q() -> list[tuple[bytes, str, bytes]]:
            rows = self._conn().execute(
                "SELECT key, request, body, encoding FROM cache_entry WHERE key > ? AND status = 200"
                " AND (source IN ('rdap_domain', 'rdap_registrar')"
                " OR (source = 'iana' AND request LIKE '%/rdap/dns.json'))"
                " ORDER BY key LIMIT ?", (after, limit)).fetchall()
            return [(k, r, zlib.decompress(b) if enc == "zlib" else bytes(b)) for k, r, b, enc in rows]
        return await self._run(q)

    async def host_answered(self, host: str) -> None:
        """The host answered: its run of host-wide rests is over (the events stay as history)."""
        def w() -> None:
            self._conn().execute("INSERT INTO meta (name, value) VALUES (?, ?)"
                                 " ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                                 (f"answered:{host}", repr(time.time())))
        await self._run(w)

    async def add_outcomes(self, rows: list[tuple[str, str, int, str, int]]) -> None:
        def w() -> None:
            db = self._conn()
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("INSERT OR IGNORE INTO meta (name, value) VALUES ('outcomes_since', ?)",
                           (repr(float(min(r[2] for r in rows))),))
                db.executemany("INSERT INTO outcome (host, ip_key, slot, what, n) VALUES (?,?,?,?,?)"
                               " ON CONFLICT(host, ip_key, slot, what) DO UPDATE SET n = n + excluded.n", rows)
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        if rows:
            await self._run(w)

    async def set_last_use(self, rows: list[tuple[str, str, float]]) -> None:
        def w() -> None:
            self._conn().executemany("INSERT INTO last_use (host, ip_key, at) VALUES (?,?,?) ON CONFLICT(host, ip_key)"
                                     " DO UPDATE SET at = max(at, excluded.at)", rows)
        if rows:
            await self._run(w)

    async def last_use(self) -> list[tuple[str, str, float]]:
        """Every row, oldest first: from the index alone, and off the thread that looks answers up."""
        return await self._report("SELECT host, ip_key, at FROM last_use ORDER BY at")

    async def outcomes(self, since: float) -> tuple[list[tuple], float]:
        """(rows (host, ip, slot, what, n), when counting began)."""
        def q() -> tuple[list[tuple], float]:
            db = self._conn()
            began = db.execute("SELECT value FROM meta WHERE name = 'outcomes_since'").fetchone()
            return (db.execute("SELECT host, ip_key, slot, what, n FROM outcome WHERE slot >= ?", (since,)).fetchall(),
                    float(began[0]) if began else time.time())
        return await self._run(q)

    async def refusals(self, since: float, limit: int = 1000) -> list[dict]:
        cols = ("at", "source", "host", "interface", "public_ip", "kind", "status", "detail", "retry_at", "retry_from")
        rows = await self._report(f"SELECT {', '.join(cols)} FROM rate_limit_event WHERE at >= ?"
                                  " ORDER BY at DESC LIMIT ?", (since, limit))
        return [dict(zip(cols, r)) for r in rows]

    async def close(self) -> None:
        if self._report_db is not None:
            self._report_db.interrupt()  # a report under way must not hold up the stop
        try:
            await self.flush_hits()
        finally:
            def c() -> None:
                if self._db is not None:
                    self._db.close()
                    self._db = None
            await self._run(c)
            self._pool.shutdown(wait=True)

            def r() -> None:
                if self._report_db is not None:
                    self._report_db.close()
                    self._report_db = None
            await asyncio.get_running_loop().run_in_executor(self._report_pool, r)
            self._report_pool.shutdown(wait=True)
