"""The cache itself: look up, fetch once, store with the right lifetime, prune.

* Identical requests that arrive while a fetch is in flight wait for that one
  fetch instead of each going upstream.
* A fetch carries on after the tool that asked has given up (mailchecker waits
  only 20 s for crt.sh), so the tool's next attempt is a hit.
* An answer is stored for the shortest of: the source's TTL, the TTL the
  answer states, and cache.max_ttl (30 days at most). It is never served after
  that, and the pruner deletes it.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

import dns.message

from . import fresh, learn, keys, uselog, rdapbases, ttl as ttlmod, validate
from .config import Config, Source, keep_by_source, keep_expired
from .dnszones import DnsZones
from . import crtsh_db
from .crtsh_db import CrtshDatabase, translate as crtsh_translate
from .outbound import OutboundPool, UpstreamError, UpstreamResponse, open_files
from .store import Entry, Store

log = logging.getLogger(__name__)

HEADER = "X-Source-Cache"


def _answer_headers(status: int, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """A normal answer goes out without "Retry-After". There it only says when the same question is worth
    asking again (Cert Spotter: an hour, at the end of every list), which the cache decides here. Hypermass
    took it for a limit and held back all its other domains, and a cached one would repeat it for a day."""
    return [(k, v) for k, v in headers if k.lower() != "retry-after"] if status == 200 else list(headers)


# Library and command-line defaults that identify no one. Sources such as SEC and
# Wikidata refuse them, so a source's ``user_agent`` replaces them (and a missing one).
# An e-mail address or a web address. "@" alone was enough once: a script's unevaluated "$(grep ...@...)" went to
# Wikimedia as our contact (Dec 2026).
CONTACT = re.compile(r"[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+|https?://\w|\bwww\.\w", re.IGNORECASE)
GENERIC_UA = re.compile(
    r"^(curl|wget|python-httpx|httpx|python-requests|python-urllib|aiohttp|go-http-client|okhttp|java"
    r"|libwww-perl|node-fetch|undici|axios|node)\b", re.IGNORECASE)


def _rss_kb() -> int:
    try:
        with open("/proc/self/status") as f:
            return int(f.read().split("VmRSS:")[1].split()[0])
    except (OSError, IndexError, ValueError):
        return 0


def _trim_heap() -> None:
    """Hand freed heap memory back to the system (glibc's malloc_trim). Answers and pages of up to
    several MB, read and freed on several threads, leave the C heap fragmented: the process grew by about
    50 MB an hour with Python's own objects staying near 20 MB."""
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
    except OSError:
        return
    before = _rss_kb()
    libc.malloc_trim(0)
    after = _rss_kb()
    if before - after > 10_000:
        log.info("returned %d MB of freed memory to the system (%d MB now)", (before - after) // 1024, after // 1024)


def seconds_until_utc(hour: int, minute: int, now: float | None = None) -> float:
    """Seconds until the next HH:MM UTC (a daily quota's reset), at least a minute."""
    import datetime as _dt
    now_dt = _dt.datetime.fromtimestamp(time.time() if now is None else now, _dt.timezone.utc)
    nxt = now_dt.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if nxt <= now_dt:
        nxt += _dt.timedelta(days=1)
    return max(60.0, (nxt - now_dt).total_seconds())


LEARN_WAIT = 3.0  # seconds /stats waits for a new result of learned() before it gives the last one


async def learned(config: Config, store: Store, days: float = 14) -> dict[str, dict]:
    """What each host seems to do (learn.py), from the outcomes in the cache database."""
    rows, began = await store.outcomes(time.time() - days * 86400)
    resets = {h: s.rate_limit_reset_utc for h in {r[0] for r in rows}
              for s in [config.source_for(h, "/")] if s and s.rate_limit_reset_utc}
    # seconds of work for two weeks of a busy cache: not on the event loop, where no lookup is answered meanwhile
    return await asyncio.to_thread(learn.learn, rows, began, resets)


def upstream_headers(source: Source | None, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The request headers to send upstream: the client's, with a generic User-Agent replaced (and
    sourcecache's own refresh header left out)."""
    headers = [(k, v) for k, v in headers if k.lower() != fresh.HEADER.lower()]
    if source is None or not source.user_agent:
        return headers
    uas = [v for k, v in headers if k.lower() == "user-agent"]
    if uas and any(v.strip() and not GENERIC_UA.match(v.strip()) for v in uas):
        own = next(v.strip() for v in uas if v.strip() and not GENERIC_UA.match(v.strip()))
        if CONTACT.search(own):
            return headers  # the tool identifies itself and how to reach its operator: keep it
        # the tool names itself but gives no contact (structurefinder without --contact): Wikimedia's robot
        # policy and SEC refuse that, so the operator's contact from the configuration goes with it
        return [(k, v) for k, v in headers if k.lower() != "user-agent"] + [
            ("User-Agent", f"{own} ({source.user_agent})")]
    return [(k, v) for k, v in headers if k.lower() != "user-agent"] + [("User-Agent", source.user_agent)]


@dataclass
class ClientRequest:
    method: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    headers: list[tuple[str, str]]
    body: bytes = b""
    lane: str = "source"  # "web": from the web port (any site's pages)
    asked: tuple[str, bytes | None] = ("", None)  # source and cache key, once known (for the use log)

    @property
    def url(self) -> str:
        default = {"https": 443, "http": 80}.get(self.scheme)
        netloc = self.host if self.port in (None, default) else f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}{self.path or '/'}" + (f"?{self.query}" if self.query else "")

    def header(self, name: str) -> str:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return ""


@dataclass
class Answer:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    cache: str  # HIT | MISS | SHARED | BYPASS | ERROR | STALE | NOT-CACHED


@dataclass
class SourceMetrics:
    requests: int = 0  # requests from tools
    hits: int = 0
    misses: int = 0  # went upstream
    shared: int = 0  # waited for an identical request already in flight
    bypass: int = 0  # not cacheable (credentials, method), forwarded
    upstream: int = 0  # requests sent upstream (including bypass)
    stored: int = 0
    not_stored: Counter = field(default_factory=Counter)
    errors: int = 0
    database: int = 0  # misses answered from a source's database (crt.sh) instead of its web API
    stale: int = 0  # failed lookups answered with an expired answer
    refreshed: int = 0  # unexpired answers fetched again because the tool asked for fresh data

    def as_dict(self) -> dict:
        saved = self.requests - self.upstream
        return {
            "requests": self.requests, "hits": self.hits, "misses": self.misses, "shared": self.shared,
            "bypass": self.bypass, "upstream": self.upstream, "stored": self.stored,
            "not_stored": dict(self.not_stored), "errors": self.errors, "database": self.database,
            "stale": self.stale, "refreshed": self.refreshed,
            "upstream_saved": saved, "hit_ratio": round(self.hits / self.requests, 3) if self.requests else None,
        }


@dataclass
class _Fetched:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes


def _key_id(source: Source | None, req: ClientRequest) -> str | None:
    if source is not None and source.validate == "web":
        return None  # any site's pages: a "token" in a link is no quota of ours
    if source is None:
        return keys.key_id(req.headers, req.query)
    return keys.key_id(req.headers, req.query, req.body, source.key_headers, source.key_params, source.key_json)


class CacheService:
    def __init__(self, config: Config, store: Store, pool: OutboundPool):
        self.config = config
        self.store = store
        self.pool = pool
        self.metrics: dict[str, SourceMetrics] = {}
        self.crtsh = CrtshDatabase(pool)
        self.uses = uselog.UseLog(config.use_log)
        self.zones = DnsZones(config, self, pool)
        self._inflight: dict[bytes, asyncio.Task] = {}
        self._tasks: set[asyncio.Task] = set()
        self._started = time.time()
        self.last_prune: dict | None = None
        self._stats: asyncio.Task | None = None
        self._learned: tuple[dict, float, float] = ({}, float("-inf"), 0.0)  # result, when, seconds it took
        self._learning: asyncio.Task | None = None

    def m(self, name: str) -> SourceMetrics:
        mm = self.metrics.get(name)
        if mm is None:
            mm = self.metrics[name] = SourceMetrics()
        return mm

    # -- background work ---------------------------------------------------------------
    def start(self) -> None:
        self._spawn(self._maintenance())
        self._spawn(self._load_rdap_bases())

    def _learn_rdap(self, source: Source, req: ClientRequest, r: UpstreamResponse) -> None:
        """RDAP servers a stored answer names: registrars' (a registry's answer), registries' (IANA)."""
        if r.status != 200:
            return
        if source.name in ("rdap_domain", "rdap_registrar"):
            n = self.config.rdap_bases.learn(r.body)
        elif source.name == "iana" and req.path.endswith("/rdap/dns.json"):
            n = self.config.rdap_bases.learn(r.body, bootstrap=True)
        else:
            return
        if n:
            log.info("learned %d RDAP server(s) from %s%s", n, req.host, req.path[:80])

    async def _load_rdap_bases(self) -> None:
        """The RDAP servers learned before; once, those named by the answers already stored."""
        bases = self.config.rdap_bases
        try:
            bases.load(await self.store.get_meta(rdapbases.META_KEY))
            if await self.store.get_meta(rdapbases.META_KEY + ":backfilled") is None:
                after, seen = b"", 0
                while rows := await self.store.rdap_bodies(after):
                    for key, request, body in rows:
                        bases.learn(body, bootstrap=request.endswith("/rdap/dns.json"))
                    after, seen = rows[-1][0], seen + len(rows)
                    await asyncio.sleep(0)
                await self.store.set_meta(rdapbases.META_KEY, bases.dump())
                await self.store.set_meta(rdapbases.META_KEY + ":backfilled", repr(time.time()))
                log.info("RDAP servers: %d learned from %d stored answers", len(bases), seen)
            else:
                log.info("RDAP servers: %d learned earlier", len(bases))
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("loading learned RDAP servers failed")

    async def _save_rdap_bases(self) -> None:
        if self.config.rdap_bases.changed:
            await self.store.set_meta(rdapbases.META_KEY, self.config.rdap_bases.dump())

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    def restore_rotation(self) -> asyncio.Task:
        """Carry on each host's rotation where the last process left it, in the background."""
        async def go() -> None:
            try:
                rows = await self.store.last_use()
                for i in range(0, len(rows), 5000):  # hundreds of thousands: requests get their turn in between
                    self.pool.restore_use(rows[i:i + 5000])
                    await asyncio.sleep(0)
            except Exception:
                log.exception("the rotation's history could not be read; starting afresh")
        return self._spawn(go())

    async def _maintenance(self) -> None:
        next_prune = 0.0
        while True:
            try:
                await self.store.flush_hits()
                await self._save_rdap_bases()
                await self.pool.learn_public_ips()
                await self.store.add_outcomes(self.pool.take_outcomes())
                await self.store.set_last_use(self.pool.take_used())
                if time.monotonic() >= next_prune:
                    _trim_heap()
                    n = self.pool.forget_idle_sites()
                    if n:
                        log.info("forgot %d idle sites", n)
                    await self.prune()
                    next_prune = time.monotonic() + self.config.prune_interval
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("cache maintenance failed")
            await asyncio.sleep(min(60.0, self.config.prune_interval))

    async def prune(self) -> int:
        t0 = time.time()
        n = await self.store.prune(keep_expired=keep_expired(self.config),
                                   keep_by_source=keep_by_source(self.config))
        self.last_prune = {"at": t0, "deleted": n, "seconds": round(time.time() - t0, 3)}
        if n:
            log.info("pruned %d expired answers", n)
        return n

    async def stop(self) -> None:
        for t in list(self._tasks):
            t.cancel()
        for t in list(self._tasks):
            try:
                await t
            except BaseException:  # noqa: BLE001 - shutting down
                pass
        try:
            await self._save_rdap_bases()
        except Exception:  # noqa: BLE001 - shutting down; saved every minute anyway
            pass
        await self.crtsh.close()
        self.uses.close()

    # -- coalescing --------------------------------------------------------------------
    async def coalesce(self, key: bytes, metrics: SourceMetrics, factory) -> tuple[object, bool]:
        """Run ``factory()`` once per key at a time. Returns (result, shared).

        The fetch runs as its own task, so it completes and is stored even if
        every caller waiting on it disconnects.
        """
        task = self._inflight.get(key)
        shared = task is not None
        if task is None:
            metrics.misses += 1
            task = self._spawn(factory())
            self._inflight[key] = task

            def done(t: asyncio.Task, key=key) -> None:
                if self._inflight.get(key) is t:
                    del self._inflight[key]
                if not t.cancelled() and t.exception() is not None:
                    log.debug("fetch failed: %s", t.exception())

            task.add_done_callback(done)
        else:
            metrics.shared += 1
        return await asyncio.shield(task), shared

    # -- HTTP --------------------------------------------------------------------------
    def _cache_key(self, source: Source, req: ClientRequest) -> bytes | None:
        """The cache key, or None when the request must not be cached."""
        if (keys.has_credentials(req.headers, req.query, source.key_headers, source.key_params)
                or req.header("range")):
            return None
        query = keys.strip_params(req.query, source.key_params)  # a paid source's key never in the key
        norm = keys.normalize(req.scheme, req.host, req.port, req.path, query)
        if req.method == "GET":
            return keys.web_key(norm) if source.validate == "web" else keys.http_key(norm)
        if req.method == "POST" and source.cache_post:
            ctype = req.header("content-type")
            if ctype.split(";")[0].strip().lower() == "application/dns-message":
                return keys.doh_post_key(norm, req.body)
            body = req.body
            if source.key_json:
                body = keys.strip_json(body, source.key_json)
                if body is None:  # the key may be in there: not cached
                    return None
            return keys.post_key(norm, ctype, body)
        return None

    async def handle(self, req: ClientRequest) -> Answer:
        try:
            ans = await self._handle(req)
            self.uses.add(req.asked[0], req.host, req.asked[1], ans.cache)
            return ans
        except Exception as e:  # noqa: BLE001 - a bug here must not look like a dead connection to the tool
            log.exception("%s %s failed", req.method, req.host)
            return _error(UpstreamError(f"internal error ({type(e).__name__})", 500))

    async def _handle(self, req: ClientRequest) -> Answer:
        req.host = req.host.lower().rstrip(".")
        source = self.config.web if req.lane == "web" else self.config.source_for(req.host, req.path)
        limits = self.config.limits_for(source, req.host)
        name = source.name if source else "(uncached)"
        mm = self.m(name)
        mm.requests += 1
        key = self._cache_key(source, req) if source else None
        req.asked = (name, key)

        if key is None:
            mm.bypass += 1
            mm.upstream += 1
            try:
                r = await self.pool.request(req.method, req.url, upstream_headers(source, req.headers),
                                            req.body, limits, self._rate_limit_check(source, req),
                                            source=source.name if source else None,
                                            not_found=source.negative_status if source else (),
                                            stall=source.stall if source else None,
                                            max_tries=source.max_tries if source else None,
                                                      key_id=_key_id(source, req),
                                            host_backoff=source.host_backoff if source else None,
                                            retry_status=source.retry_status if source else (),
                                            **self._web_options(source))
            except UpstreamError as e:
                mm.errors += 1
                return _error(e)
            return Answer(r.status, r.reason, r.headers + [(HEADER, "BYPASS")], r.body, "BYPASS")

        if "only-if-cached" in req.header("cache-control").lower():
            return await self._only_if_cached(source, key, req)
        try:
            entry = await self.store.get(key)
        except Exception:
            log.exception("cache read failed; fetching instead")
            entry = None
        if fresh.outdated(entry, fresh.from_headers(req.headers)):  # the tool asked for fresh data
            mm.refreshed += 1
            entry = None
        if entry is not None:
            mm.hits += 1
            hdrs = _answer_headers(entry.status, entry.headers) + [(HEADER, f"HIT; source={source.name}"), ("Age", str(int(entry.age)))]
            return Answer(entry.status, "", hdrs, self._fix_doh_id(req, entry.headers, entry.body), "HIT")

        derived = await self._crtsh_from_wider(source, req) if source.validate == "crtsh" and req.method == "GET" else None
        if derived is not None:
            mm.hits += 1
            return derived

        try:
            fetched, shared = await self.coalesce(key, mm, lambda: self._fill(source, key, req, limits))
        except UpstreamError as e:
            stale = await self._stale(source, key, req, str(e))
            if stale is not None:
                return stale
            mm.errors += 1
            return _error(e)
        if fetched.status == 429 or fetched.status >= 500:
            stale = await self._stale(source, key, req, f"HTTP {fetched.status}")
            if stale is not None:
                return stale
        elif validate.html_error(source, fetched.status, {k.lower(): v for k, v in fetched.headers}, fetched.body):
            stale = await self._stale(source, key, req, f"HTTP {fetched.status} with an HTML error page")
            if stale is not None:
                return stale
        elif source.validate == "web" and validate.bot_check(
                fetched.status, {k.lower(): v for k, v in fetched.headers}, fetched.body):
            # never past the check (nor from another address): a real copy from the last days stands in
            stale = await self._stale(source, key, req, "a bot check's page")
            if stale is not None:
                return stale
        state = "SHARED" if shared else "MISS"
        hdrs = _answer_headers(fetched.status, fetched.headers) + [(HEADER, f"{state}; source={source.name}")]
        return Answer(fetched.status, fetched.reason, hdrs, self._fix_doh_id(req, fetched.headers, fetched.body), state)

    async def _only_if_cached(self, source: Source, key: bytes, req: ClientRequest) -> Answer:
        """``Cache-Control: only-if-cached`` (RFC 9111): the stored answer, fresh or kept after expiry, and
        never a request upstream; 504 when there is none. domainfinder's re-runs ask HackerTarget this way,
        so a re-run does not spend its quota."""
        mm = self.m(source.name)
        try:
            entry = await self.store.get(key, stale_for=source.stale_limit(self.config.stale_for))
        except Exception:
            log.exception("cache read failed")
            entry = None
        if entry is None:
            return Answer(504, "Gateway Timeout", [("Content-Type", "text/plain"), (HEADER, "NOT-CACHED")],
                          b"sourcecache: not in the cache (only-if-cached)\n", "NOT-CACHED")
        fresh = entry.expires_at > time.time()
        if fresh:
            mm.hits += 1
        else:
            mm.stale += 1
        state = "HIT" if fresh else "STALE"
        hdrs = _answer_headers(entry.status, entry.headers) + [(HEADER, f"{state}; source={source.name}"), ("Age", str(int(entry.age)))]
        return Answer(entry.status, "", hdrs, self._fix_doh_id(req, entry.headers, entry.body), state)

    def _web_options(self, source: Source | None) -> dict:
        """The web port's pages: their own size limit, shorter timeouts, few tries for a dead site."""
        if source is None or source.validate != "web":
            return {}
        return {"max_body": source.max_body, "connect_tries": self.config.web_connect_tries,
                "timeout": (self.config.web_connect_timeout, self.config.web_timeout)}

    async def _stale(self, source: Source, key: bytes, req: ClientRequest, why: str) -> Answer | None:
        """The last answer for key, if it expired recently enough to stand in for a failed lookup."""
        try:
            entry = await self.store.get(key, stale_for=source.stale_limit(self.config.stale_for))
        except Exception:
            log.exception("cache read failed")
            return None
        if entry is None:
            return None
        mm = self.m(source.name)
        mm.stale += 1
        log.info("%s %s: %s; answering with the copy from %.1f days ago", req.method, req.host, why,
                 entry.age / 86400)
        hdrs = _answer_headers(entry.status, entry.headers) + [(HEADER, f"STALE; source={source.name}"), ("Age", str(int(entry.age))),
                                ("Warning", '110 - "Response is Stale"')]
        return Answer(entry.status, "", hdrs, self._fix_doh_id(req, entry.headers, entry.body), "STALE")

    async def _fill(self, source: Source, key: bytes, req: ClientRequest, limits) -> _Fetched:
        mm = self.m(source.name)
        if source.validate == "doh":
            own = await self._own_dns_zone(req)
            if own is not None:
                await self._maybe_store(source, key, req, own)
                return _Fetched(own.status, own.reason, own.headers, own.body)
        mm.upstream += 1
        if source.crtsh_database and req.method == "GET":
            sql = crtsh_translate(req.path, req.query)
            limit = crtsh_db.requested_limit(req.query) if sql is not None else None
            windowed = sql is not None and bool(crtsh_db.window(req.query))
            if windowed and limit is None:
                limit = crtsh_db.WEB_LIMIT  # a window without its own limit: the web API's 10,000 rows
            if sql is not None:
                try:
                    db = await self.crtsh.fetch(*sql, timeout=crtsh_db.LIMIT_QUERY_TIMEOUT if limit
                                                else crtsh_db.QUERY_TIMEOUT, patient=bool(limit))
                except Exception:  # noqa: BLE001 - whatever went wrong, the web API can still answer
                    log.exception("crt.sh database route failed; asking the web API")
                    db = None
                cut = None
                if (db is None and limit and limit > crtsh_db.WEB_LIMIT
                        and "57014" in self.crtsh.last_why):
                    # crt.sh cancelled the large search (its statement timeout): the same search with the
                    # web API's row limit is far lighter, and still the database's rows; marked as cut there
                    cut = crtsh_db.WEB_LIMIT
                    log.info("crt.sh database: %s timed out at %d rows; asking for %d", req.query[:80], limit, cut)
                    try:
                        db = await self.crtsh.fetch(sql[0], crtsh_db.with_limit(sql[1], cut), sql[2],
                                                    timeout=crtsh_db.QUERY_TIMEOUT, patient=True)
                    except Exception:  # noqa: BLE001
                        log.exception("crt.sh database route failed; asking the web API")
                        db = None
                    if db is not None:
                        db.headers = [(k, v) for k, v in db.headers if k.lower() != "x-crtsh-route"] + [
                            ("X-Crtsh-Route", f"database (limit {cut})"), ("X-Crtsh-Limit", str(cut))]
                if db is not None:
                    mm.database += 1
                    if limit and crtsh_db.truncated(db.body, cut or limit):
                        earlier = await self._earlier(source, key)
                        if earlier is not None:
                            db.body = crtsh_db.merge_earlier(db.body, earlier.body,
                                                             current_only="exclude=expired" in req.query)
                    await self._maybe_store(source, key, req, db)
                    return _Fetched(db.status, db.reason, db.headers, db.body)
            if limit is not None or crtsh_db.extended(req.path, req.query):
                # also a malformed limit or window: crt.sh would ignore it, so its answer is not that search's
                return await self._crtsh_web_for_limit(source, key, req, limits)
        r: UpstreamResponse = await self.pool.request(req.method, req.url, upstream_headers(source, req.headers),
                                                      req.body, limits, self._rate_limit_check(source, req),
                                                      source=source.name if source else None,
                                                      not_found=source.negative_status if source else (),
                                                      stall=source.stall if source else None,
                                                      max_tries=source.max_tries if source else None,
                                                      key_id=_key_id(source, req),
                                                      host_backoff=source.host_backoff if source else None,
                                                      retry_status=source.retry_status if source else (),
                                                      **self._web_options(source))
        await self._maybe_store(source, key, req, r)
        return _Fetched(r.status, r.reason, r.headers, r.body)

    async def _crtsh_from_wider(self, source: Source, req: ClientRequest) -> Answer | None:
        """A crt.sh search answered from another tool's stored, wider ones (crtsh_db.wider); not stored itself."""
        found = crtsh_db.wider(req.path, req.query)
        if found is None:
            return None
        name, queries = found
        after = fresh.from_headers(req.headers)
        entries = []
        try:
            for q in queries:
                e = await self.store.get(keys.http_key(keys.normalize(req.scheme, req.host, req.port, req.path, q)))
                if e is not None and e.status == 200 and not fresh.outdated(e, after):
                    entries.append(e)
            if not entries:
                return None
            body = crtsh_db.common_names([e.body for e in entries], name)
        except Exception:  # noqa: BLE001 - whatever went wrong, crt.sh can still be asked
            log.exception("crt.sh: could not answer %s from a stored wider search", name)
            return None
        req.asked = (source.name, entries[0].key)  # the use log: the same question as the wider search
        return Answer(200, "OK", [("Content-Type", "application/json"), (HEADER, f"HIT; source={source.name}"),
                                  ("X-Crtsh-Route", "a stored wider search"), ("Age", str(int(max(e.age for e in entries))))],
                      body, "HIT")

    async def _earlier(self, source: Source, key: bytes):
        try:
            return await self.store.get(key, stale_for=source.stale_limit(self.config.stale_for))
        except Exception:
            log.exception("cache read failed")
            return None

    async def _crtsh_web_for_limit(self, source: Source, key: bytes, req: ClientRequest, limits) -> _Fetched:
        """A search with its own row limit when the database cannot answer: the web API's answer stops at
        10,000 rows, so it is never stored under that search. An earlier database answer beats it, with the
        certificates the web API adds (domainfinder's rule)."""
        url = req.url.split("?", 1)[0] + "?" + crtsh_db.without_limit(req.query)
        win = crtsh_db.window(req.query) or {}
        earlier = await self._earlier(source, key)
        try:
            r = await self.pool.request("GET", url, upstream_headers(source, req.headers), None, limits,
                                        self._rate_limit_check(source, req), source=source.name,
                                        not_found=source.negative_status, stall=source.stall)
        except UpstreamError:
            if earlier is None:
                raise
            r = None
        web_ok = r is not None and r.status == 200 and validate.check(
            source, r.status, r.header_map(), r.body, req.host, req.path).store
        if earlier is not None:
            rows = json.loads(earlier.body)
            ids = {row.get("id") for row in rows}
            added = [row for row in json.loads(r.body) if row.get("id") not in ids
                     and crtsh_db.in_window(row, win)] if web_ok else []
            body = json.dumps(rows + added, separators=(",", ":"), ensure_ascii=False).encode()
            self.m(source.name).stale += 1
            return _Fetched(200, "OK", [("Content-Type", "application/json"), ("Age", str(int(earlier.age))),
                                        ("X-Crtsh-Route", "database (earlier answer)" + (" + web" if added else ""))],
                            body)
        body = r.body
        if web_ok and win:
            rows = json.loads(r.body)
            inside = [row for row in rows if crtsh_db.in_window(row, win)]
            body = json.dumps(inside, separators=(",", ":"), ensure_ascii=False).encode()
            hdrs = [(k, v) for k, v in r.headers if k.lower() != "content-length"] + [
                ("X-Crtsh-Route", "web (filtered to the window)")]
            if len(rows) >= crtsh_db.WEB_LIMIT - 10:
                # the web API cut the whole search off, so the window's part of it is cut off too, even with
                # no row left: a limit equal to what is here says so (a client compares its count with it)
                hdrs.append(("X-Crtsh-Limit", str(sum(int(row.get("result_count") or 1) for row in inside))))
            return _Fetched(r.status, r.reason, hdrs, body)
        return _Fetched(r.status, r.reason, r.headers + ([("X-Crtsh-Route", "web")] if web_ok else []), body)

    async def _own_dns_zone(self, req: ClientRequest) -> UpstreamResponse | None:
        """A DNS-over-HTTPS question (RFC 8484) below one of ``dns.zones``: answered from the zone's own
        servers, over our interfaces. None: the DoH service answers it."""
        try:
            if req.method == "POST":
                wire = req.body
            else:
                packed = dict(parse_qsl(req.query)).get("dns", "")
                wire = base64.urlsafe_b64decode(packed + "=" * (-len(packed) % 4))
            if len(wire) < 12:
                return None
            reply = await self.zones.answer(dns.message.from_wire(wire))
        except Exception as e:  # noqa: BLE001 - the DoH service can still answer
            log.debug("DNS zone route: %s", type(e).__name__)
            return None
        if reply is None:
            return None
        return UpstreamResponse(200, "OK", [("Content-Type", "application/dns-message")],
                                reply.to_wire(max_size=65535), "", req.host)

    def _rate_limit_check(self, source: Source | None, req: ClientRequest | None = None):
        """For OutboundPool.request: answers that mean "this IP is refused" for the source: a quota
        message (often a 200), a listed status (403 on scraped sites), a redirect to the home page."""
        if source is None or not (source.rate_limit_body or source.rate_limit_status or source.rate_limit_home_redirect):
            return None
        def check(resp: UpstreamResponse) -> tuple[float, str] | None:
            # how long to rest when the source states no retry time itself
            cooldown = (seconds_until_utc(*source.rate_limit_reset_utc) if source.rate_limit_reset_utc
                        else source.rate_limit_cooldown)
            if resp.status in source.rate_limit_status:
                return cooldown, "blocked"
            if (source.rate_limit_home_redirect and req is not None and 300 <= resp.status < 400
                    and validate.redirects_to_home_page(resp.header("location") or "", req.host, req.path)):
                return cooldown, "home_redirect"
            if resp.status >= 500 or not source.rate_limit_body:
                return None
            head = resp.body[:4096].decode("utf-8", "replace")
            return (cooldown, "quota") if any(p.search(head) for p in source.rate_limit_body) else None
        return check

    async def _maybe_store(self, source: Source, key: bytes, req: ClientRequest, r: UpstreamResponse) -> None:
        mm = self.m(source.name)
        hmap = r.header_map()
        verdict = validate.check(source, r.status, hmap, r.body, req.host, req.path)
        if not verdict.store:
            mm.not_stored[verdict.reason.split(" (")[0]] += 1
            return
        stated = ttlmod.from_http_headers(hmap) if self.config.honor_upstream_ttl else ttlmod.HeaderTTL(None, False)
        if stated.no_store and source.honor_no_store:
            mm.not_stored["upstream says no-store"] += 1
            return
        base = source.negative_ttl if verdict.negative else source.ttl
        floor = source.min_ttl if source.min_ttl is not None else self.config.min_ttl
        lifetime = ttlmod.effective(base, self.config.max_ttl, stated.seconds, verdict.stated_ttl, min_ttl=floor)
        if lifetime < 1:
            mm.not_stored["TTL under 1s"] += 1
            return
        now = time.time()
        norm = keys.normalize(req.scheme, req.host, req.port, req.path,
                              keys.strip_params(req.query, source.key_params))
        entry = Entry(key=key, source=source.name, host=r.host or req.host, request=f"{req.method} {norm}",
                      status=r.status, headers=r.headers, body=r.body, fetched_at=now,
                      expires_at=now + lifetime, negative=verdict.negative)
        try:
            await self.store.put(entry)
            mm.stored += 1
            self._learn_rdap(source, req, r)
        except Exception:
            log.exception("cache write failed for %s", norm)
            mm.not_stored["write failed"] += 1

    @staticmethod
    def _fix_doh_id(req: ClientRequest, headers: list[tuple[str, str]], body: bytes) -> bytes:
        """A DoH wire answer must carry the ID of the query it answers."""
        if req.method != "POST" or len(req.body) < 2 or len(body) < 2:
            return body
        ctype = next((v for k, v in headers if k.lower() == "content-type"), "")
        if ctype.split(";")[0].strip().lower() != "application/dns-message":
            return body
        return req.body[:2] + body[2:]

    # -- reporting ---------------------------------------------------------------------
    async def stats(self) -> dict:
        """The figures for /stats. They take seconds on a large database, so callers who ask while they are being
        worked out share the result: one who gives up and asks again must not start another count each time."""
        if self._stats is None or self._stats.done():
            self._stats = self._spawn(self._collect_stats())
        return await asyncio.shield(self._stats)

    async def _collect_stats(self) -> dict:
        stored = await self.store.stats(hits=False)
        names = sorted(set(self.metrics) | set(stored))
        return {
            "uptime_seconds": int(time.time() - self._started),
            "in_flight": len(self._inflight),
            "open_files": open_files(),
            "last_prune": self.last_prune,
            "sources": {
                n: {**self.m(n).as_dict(), "stored_entries": stored[n].entries if n in stored else 0,
                    "stored_bytes": stored[n].bytes_stored if n in stored else 0,
                    "raw_bytes": stored[n].bytes_raw if n in stored else 0}
                for n in names
            },
            "crtsh_database": self.crtsh.stats(),
            **self.pool.stats(),
            "unavailable": await self.store.availability(),
            "refusals_24h": await self._refusal_summary(time.time() - 86400),
            "learned": await self._what_was_learned(),
        }

    async def _what_was_learned(self) -> dict[str, dict]:
        """learned(), worked out again at once when that is quick, else only when the last result is older than
        50 times what it took: it covers two weeks and changes slowly. While a new one is in the making the last one is given."""
        result, at, took = self._learned
        if (took < 0.2 or time.monotonic() - at > 50 * took) and (self._learning is None or self._learning.done()):
            async def work() -> None:
                t = time.monotonic()
                r = await learned(self.config, self.store)
                self._learned = (r, time.monotonic(), time.monotonic() - t)
            self._learning = self._spawn(work())
        if self._learning is not None and not self._learning.done():
            await asyncio.wait([self._learning], timeout=LEARN_WAIT)
        if self._learning is not None and self._learning.done() and not self._learning.cancelled():
            self._learning.result()
        return self._learned[0]

    async def _refusal_summary(self, since: float) -> list[dict]:
        """Refusals since ``since`` per host, public IP and kind (the rows are in rate_limit_event)."""
        rows = await self.store.refusals(since, limit=100_000)

        def count() -> list[dict]:
            counts: dict[tuple, dict] = {}
            for e in rows:
                k = (e["host"], e["public_ip"] or e["interface"], e["kind"])
                c = counts.setdefault(k, {"host": k[0], "public_ip": k[1], "kind": k[2], "count": 0, "last": 0.0})
                c["count"] += 1
                c["last"] = max(c["last"], e["at"])
            return sorted(counts.values(), key=lambda c: (c["host"], c["public_ip"], c["kind"]))
        return await asyncio.to_thread(count)


def _error(e: UpstreamError) -> Answer:
    body = f"sourcecache: {e}\n".encode()
    return Answer(e.status, "", [("Content-Type", "text/plain"), (HEADER, "ERROR")], body, "ERROR")
