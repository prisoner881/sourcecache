"""WHOIS (port 43) listeners.

Raw WHOIS connections ignore proxy settings, and the protocol does not name
the server being asked. So each listener stands in for one WHOIS server: a tool
is pointed at it with a hostname override (``whois.verisign-grs.com`` ->
``127.10.0.2`` in /etc/hosts or Kubernetes hostAliases), and the listener on
``127.10.0.2:43`` asks the real server through the outbound interfaces.

A tool that can speak to the proxy needs no listener: ``CONNECT <server>:43`` on
the proxy port is answered here too (proxy.py), for any WHOIS server.

When a server cannot be asked, the connection closes without an answer, as a
failed direct connection would: a made-up text could be taken for a reply.

Replies that match ``whois.rate_limit_patterns`` count as HTTP 429: that
interface rests for the server and the query moves to another interface; they
are never stored. A reply that holds an answer is not one of them, whatever its
terms of use say about "too many queries" (see ``_answers``). Replies matching ``whois.no_match_patterns`` are stored for
``whois.negative_ttl`` only.
"""

from __future__ import annotations

import asyncio
import logging
import re
import socket
import time

from . import fresh, httpio, keys, retry as retry_time
from .config import Config, WhoisListener
from .outbound import AllInterfacesResting, OutboundPool, UpstreamError
from .service import CacheService
from .store import Entry

log = logging.getLogger(__name__)

SOURCE = "whois"
MAX_QUERY = 4096
MAX_REPLY = 4 * 2**20
NO_SUCH_HOST_FOR = 600.0  # a server name that does not exist is not asked again for ten minutes
_NO_SUCH_NAME = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
# a registration's event with its date: "Creation Date: 2003-09-15T...", "Registered on: 01-Aug-1996"
_DATED = re.compile(r"(?im)^[ \t]*[^:\n]*(?:creat|regist|expir|renew|updat|chang|modif)[^:\n]*:.*\b(?:19|20)\d\d\b")
UNREACHABLE_TRIES = 3  # a server that answers none of three interfaces is down; more would only take longer


async def read_query(reader: asyncio.StreamReader, timeout: float) -> bytes:
    """A one-line query, or a bulk ``begin`` ... ``end`` block (bgp.tools style)."""
    buf = b""
    while True:
        try:
            chunk = await asyncio.wait_for(reader.read(1024), timeout)
        except TimeoutError:
            break
        if not chunk:
            break
        buf += chunk
        if len(buf) > MAX_QUERY:
            raise ValueError("query too long")
        text = buf.decode("utf-8", "replace")
        if text.lstrip().lower().startswith("begin"):
            if re.search(r"(?im)^\s*end\s*$", text):
                break
        elif b"\n" in buf:
            break
    return buf



class _Limited(UpstreamError):
    """Every interface tried got the server's rate-limit text (kept in ``reply``, never stored)."""

    def __init__(self, reply: bytes):
        super().__init__("rate limited on every interface tried")
        self.reply = reply

class WhoisServer:
    def __init__(self, config: Config, service: CacheService, pool: OutboundPool):
        self.config = config
        self.service = service
        self.pool = pool
        self.servers: list[asyncio.base_events.Server] = []
        self._rate = [re.compile(p) for p in config.whois_rate_limit_patterns]
        self._no_such_host: dict[str, float] = {}  # server name -> until when it is not asked
        self._nomatch = [re.compile(p) for p in config.whois_no_match_patterns]

    async def start(self) -> None:
        for li in self.config.whois_listeners:
            host, port = li.listen
            srv = await asyncio.start_server(
                self.pool.connections.counted(lambda r, w, li=li: self._client(li, r, w)), host, port)
            self.servers.append(srv)
            log.info("WHOIS listener %s:%d -> %s", host, port, li.server)

    async def close(self) -> None:
        await httpio.stop_servers(self.servers)

    async def converse(self, server: str, reader, writer, after: float | None = None) -> None:
        """One WHOIS exchange with a client: its query, the reply (nothing when there is none).
        ``after``: the tool asked for fresh data: an answer stored before then is asked again."""
        raw = await read_query(reader, self.config.whois_timeout)
        if raw.strip():
            writer.write(await self.answer(server, raw, after))
            await writer.drain()

    async def _client(self, li: WhoisListener, reader, writer) -> None:
        try:
            await self.converse(li.server, reader, writer)
        except (ValueError, ConnectionError):
            pass
        except Exception:
            log.exception("WHOIS listener failed")
        finally:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 5)
            except Exception:  # noqa: BLE001
                pass

    async def answer(self, server: str, raw: bytes, after: float | None = None) -> bytes:
        body, key, state = await self._answer(server, raw, after)
        self.service.uses.add(SOURCE, server, key, state)
        return body

    async def _answer(self, server: str, raw: bytes, after: float | None) -> tuple[bytes, bytes, str]:
        query = raw.decode("utf-8", "replace")
        key = keys.whois_key(server, query)
        mm = self.service.m(SOURCE)
        mm.requests += 1
        try:
            entry = await self.service.store.get(key)
        except Exception:
            log.exception("cache read failed; asking the server")
            entry = None
        if fresh.outdated(entry, after):
            mm.refreshed += 1
            entry = None
        if entry is not None:
            mm.hits += 1
            return entry.body, key, "HIT"
        try:
            body, shared = await self.service.coalesce(key, mm, lambda: self._fill(server, query, raw, key))
        except _Limited as e:  # every interface tried was turned away: an earlier real answer beats that text
            stale = await self._stale(key, server, "rate limited")
            return stale or e.reply, key, "STALE" if stale else "ERROR"
        except UpstreamError as e:
            stale = await self._stale(key, server, str(e))
            if stale is not None:
                return stale, key, "STALE"
            mm.errors += 1
            log.info("WHOIS %s: no answer: %s", server, e)
            return b"", key, "ERROR"
        return body, key, "SHARED" if shared else "MISS"

    async def _stale(self, key: bytes, server: str, why: str) -> bytes | None:
        try:
            entry = await self.service.store.get(key, stale_for=self.config.stale_for)
        except Exception:
            log.exception("cache read failed")
            return None
        if entry is None:
            return None
        self.service.m(SOURCE).stale += 1
        log.info("WHOIS %s: %s; answering with the copy from %.1f days ago", server, why, entry.age / 86400)
        return entry.body

    def _rate_limited(self, text: str, query: str) -> bool:
        found = [m.start() for p in self._rate if (m := p.search(text))]
        return bool(found) and not self._answers(text, query, min(found))

    def _answers(self, text: str, query: str, before: int) -> bool:
        """Whether a reply with rate-limit wording at ``before`` still answers the query. Many registries' terms
        of use, printed under every answer, mention query limits. An answer says "not found" ahead of that wording,
        or holds the record of the domain asked about: its name in a domain field, and a dated event."""
        if any(m.start() < before for p in self._nomatch if (m := p.search(text))):
            return True
        words = query.split()
        name = re.escape(words[-1].strip(".=\"'").lower()) if words else ""
        return bool(name and re.search(rf"(?im)^[ \t]*domain(?:[ _]?name)?[ \t.]*:\s*{name}\.?[ \t]*\r?$", text)
                    and _DATED.search(text))

    async def _fill(self, server: str, query: str, raw: bytes, key: bytes) -> bytes:
        mm = self.service.m(SOURCE)
        limits = self.config.whois_limits
        tried: set[str] = set()
        last_limited: bytes | None = None
        unreachable = 0
        if self._no_such_host.get(server, 0.0) > time.time():
            raise UpstreamError(f"{server}: no such host (looked up less than {NO_SUCH_HOST_FOR:.0f} s ago)")
        while True:
            if unreachable >= UNREACHABLE_TRIES or len(tried) >= self.config.max_tries:
                if last_limited is not None:
                    mm.not_stored["rate limited"] += 1
                    raise _Limited(last_limited)
                raise UpstreamError(f"{server}: no answer on {len(tried)} interfaces")
            try:
                iface = await self.pool.acquire(server, limits, tried)
            except AllInterfacesResting as e:
                if last_limited is not None:
                    mm.not_stored["rate limited"] += 1
                    raise _Limited(last_limited) from e
                raise UpstreamError(f"{server}: every interface is resting") from e
            tried.add(iface.name)
            mm.upstream += 1
            try:
                reply = await self._ask(iface, server, raw)
            except socket.gaierror as e:
                if e.errno not in _NO_SUCH_NAME:
                    raise UpstreamError(f"{server}: cannot look up the name: {e}") from e
                # the name does not exist: the same from every interface, so ask none of the others
                self._no_such_host[server] = time.time() + NO_SUCH_HOST_FOR
                raise UpstreamError(f"{server}: no such host") from e
            except (OSError, TimeoutError, UpstreamError) as e:
                iface.errors += 1
                self.pool.refused(server, iface, 15.0, kind="connect_error", retry_from="default",
                                  detail=f"{type(e).__name__}: {e}", source=SOURCE)
                log.info("WHOIS %s via %s: %s", server, iface.name, e)
                unreachable += 1
                continue
            finally:
                await self.pool.release(server, iface)
            text = reply.decode("utf-8", "replace")
            if not reply.strip():  # the server closed without a word: a failure, never stored
                mm.not_stored["empty reply"] += 1
                raise UpstreamError(f"{server}: empty reply")
            if self._rate_limited(text, query):
                iface.rate_limited += 1
                stated, where = retry_time.from_body(reply, time.time())
                wait = stated if stated is not None else self.config.default_cooldown
                self.pool.refused(server, iface, wait, kind="whois", retry_from=where or "default",
                                  detail=text[:200], source=SOURCE)
                last_limited = reply
                continue
            self.pool.note(server, iface, "ok")
            negative = any(p.search(text) for p in self._nomatch)
            lifetime = min(self.config.whois_negative_ttl if negative else self.config.whois_ttl, self.config.max_ttl)
            now = time.time()
            try:
                await self.service.store.put(Entry(
                    key=key, source=SOURCE, host=server, request=keys.whois_request(server, query),
                    status=200, headers=[], body=reply, fetched_at=now, expires_at=now + lifetime,
                    negative=negative))
                mm.stored += 1
            except Exception:
                log.exception("cache write failed for WHOIS %s", server)
            return reply

    async def _ask(self, iface, server: str, raw: bytes) -> bytes:
        t = self.config.whois_timeout
        reader, writer = await self.pool.open_tcp(iface, server, 43, self.config.connect_timeout)
        try:
            # A bulk block whose "end" has no line break (Hypermass) is answered too, but only after the server has
            # waited for more: 5.3 s instead of 0.3 at bgp.tools, with the address's only slot taken all the while.
            bulk = raw.lstrip().lower().startswith(b"begin")
            q = raw if raw.endswith(b"\n") else raw + (b"\n" if bulk else b"\r\n")
            writer.write(q)
            await writer.drain()
            out = bytearray()
            deadline = time.monotonic() + t
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError(f"{server}: reply not finished within {t:.0f}s")
                chunk = await asyncio.wait_for(reader.read(65536), left)
                if not chunk:
                    break
                out += chunk
                if len(out) > MAX_REPLY:
                    raise UpstreamError(f"{server}: reply too large")
            return bytes(out)
        finally:
            writer.close()
