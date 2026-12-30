"""Admin endpoint: health, statistics, purge, prune and the CA certificate.

    GET  /healthz                   "ok" (never needs the token)
    GET  /dashboard                 a page with graphs of all this, for a browser (/ leads there)
    GET  /dashboard.json            the figures behind it
    GET  /dashboard/detail.json?card=N&row=NAME   what a card's program tells about one of its rows
    GET  /logs                      a page with the event log (events.py), for a browser
    GET  /logs.json?program=&level=&text=&since=&until=&limit=&offset=   the events behind it, newest first
    GET  /debug/memory              JSON: table sizes, process size, top allocations (SOURCECACHE_TRACEMALLOC=1)
    GET  /stats                     JSON: per-source hits, misses, upstream requests saved, stored
                                    entries and bytes; per-interface requests, 429s, errors; resting hosts
    GET, POST /dashboard/action.json?card=N&row=NAME[&action=NAME]   how a button's action is going; press it
    GET  /ca.pem                    the CA certificate tools must trust
    POST /purge?source=NAME         delete cached answers by source, host or key (hex), or all=1
         /purge?host=HOST
         /purge?key=HEX
         /purge?all=1
    POST /prune                     delete expired answers now

With ``admin.token`` set, every path but /healthz, /discover and the empty page needs ``Authorization: Bearer <token>``.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
from urllib.parse import parse_qs, urlsplit

from . import httpio
from .certs import Authority
from .config import Config
from .dashboard import Dashboard, page
from .events import EventLog
from .service import CacheService

log = logging.getLogger(__name__)

PAGE_HEADERS = [
    ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';"
                                " connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none';"
                                " frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"),
]


class AdminServer:
    def __init__(self, config: Config, service: CacheService, authority: Authority):
        self.config = config
        self.service = service
        self.ca = authority
        self.server: asyncio.base_events.Server | None = None
        self.dashboard = Dashboard(config, service)
        self.events = EventLog([*([config.event_file] if config.event_file else []), *config.admin_events])

    async def start(self) -> None:
        if not self.config.admin_listen:
            return
        await self.dashboard.start()
        host, port = self.config.admin_listen
        self.server = await asyncio.start_server(self.service.pool.connections.counted(self._client), host, port)
        log.info("admin endpoint on http://%s:%d/", host, port)

    async def close(self) -> None:
        if self.server:
            await httpio.stop_servers([self.server])
        await self.dashboard.close()

    def _authorized(self, head: httpio.RequestHead) -> bool:
        if not self.config.admin_token:
            return True
        got = head.header("authorization")
        return hmac.compare_digest(got.encode(), f"Bearer {self.config.admin_token}".encode())

    async def _client(self, reader, writer) -> None:
        try:
            head = await httpio.read_head(reader, timeout=30)
            if head is None:
                return
            await httpio.read_body(reader, writer, head)
            await self._route(head, writer)
        except httpio.BadRequest as e:
            await httpio.simple(writer, 400, f"{e}\n")
        except (ConnectionError, TimeoutError):
            pass  # who asked is gone
        except Exception:
            log.exception("admin request failed")
            try:
                await httpio.simple(writer, 500, "internal error\n")
            except Exception:  # noqa: BLE001
                pass
        finally:
            writer.close()

    @staticmethod
    def _from_elsewhere(head: httpio.RequestHead) -> bool:
        """A browser names the page a POST comes from. Only this server's own pages may change anything: no other
        site open in the browser, also not one whose name was made to point here (so the host must be an address)."""
        origin = head.header("origin")
        if not origin:
            return False  # not a browser
        host = head.header("host")
        name = urlsplit("//" + host).hostname or ""
        try:
            ipaddress.ip_address(name)
        except ValueError:
            if name != "localhost":
                return True
        return origin not in (f"http://{host}", f"https://{host}")

    def _memory(self) -> dict:
        """What the service holds in memory: its tables' sizes, the process's size, and with
        SOURCECACHE_TRACEMALLOC=1 at start-up, where Python allocated the most."""
        import gc
        import tracemalloc

        svc, pool = self.service, self.service.pool
        sizes = {
            "inflight": len(svc._inflight), "tasks": len(svc._tasks),
            "store_hits_pending": len(getattr(svc.store, "_hits", {})),
            "pool_state": len(pool._state), "pool_by_host": len(pool._by_host),
            "pool_conditions": len(pool._cond), "pool_rotation": len(pool.rotation),
            "pool_unreachable": len(pool.unreachable_until), "pool_web_hosts": len(pool.web_hosts),
            "pool_used_pending": len(pool._used), "pool_outcomes_pending": len(pool._outcomes),
            "tls_contexts": len(self.ca._contexts), "gc_objects": len(gc.get_objects()),
        }
        out = {"sizes": sizes}
        try:
            with open("/proc/self/status") as f:
                out["rss_kb"] = int(f.read().split("VmRSS:")[1].split()[0])
        except (OSError, IndexError, ValueError):
            pass
        from asyncio import sslproto
        states: dict[str, int] = {}
        for o in gc.get_objects():
            if isinstance(o, sslproto.SSLProtocol):
                key = f"{getattr(o, '_state', '?')}" + (" closed" if getattr(o, "_transport", None) is None else "")
                states[key] = states.get(key, 0) + 1
        out["tls_connections_in_memory"] = states
        if tracemalloc.is_tracing():
            snap = tracemalloc.take_snapshot()
            out["top"] = [f"{st.size / 1e6:.1f} MB {st.count} blocks {st.traceback.format()[-1].strip()}"
                          for st in snap.statistics("lineno")[:25]]
        return out

    def _discover(self, name: str = "") -> dict:
        """What a tool needs to use sourcecache with no settings of its own: where its ports are, the
        CA certificate to trust, and how to ask for fresh data (see fresh.py). With a name
        (``?as=dnschecker``) the addresses carry it, for the use log."""
        from . import __version__, fresh, uselog

        def url(hp):
            return f"http://{who}{hp[0]}:{hp[1]}" if hp else None
        c = self.config
        who = f"{name}@" if uselog.NAME.fullmatch(name) else ""
        return {
            "version": __version__,
            "proxy": url(c.proxy_listen),
            "web": url(c.web_listen),
            "dns": [f"{h}:{p}" for h, p in c.dns_listeners],
            "ca_pem": self.ca.cert_pem.decode() if isinstance(self.ca.cert_pem, bytes) else self.ca.cert_pem,
            "fresh": {"header": fresh.HEADER, "dns_option": fresh.DNS_OPTION, "dns_option_unit": "ms"},
        }

    async def _route(self, head: httpio.RequestHead, writer) -> None:
        parts = urlsplit(head.target)
        path, q = parts.path, {k: v[-1] for k, v in parse_qs(parts.query).items()}
        if path == "/healthz":
            return await httpio.simple(writer, 200, "ok\n")
        if path == "/discover" and head.method == "GET":  # no token: nothing secret, and tools need it first
            body = json.dumps(self._discover(q.get("as", "")), indent=2) + "\n"
            return await httpio.simple(writer, 200, body, ctype="application/json")
        if path == "/" and head.method == "GET":
            return await httpio.simple(writer, 302, "", extra=[("Location", "/dashboard")])
        if path in ("/dashboard", "/logs") and head.method == "GET":  # hold no figures: they ask for the token
            return await httpio.write_response(writer, 200, [("Content-Type", "text/html; charset=utf-8"),
                                                             *PAGE_HEADERS], page(path[1:]), keep_alive=False)
        if not self._authorized(head):
            return await httpio.simple(writer, 401, "token required\n", extra=[("WWW-Authenticate", "Bearer")])
        if head.method == "POST" and self._from_elsewhere(head):
            return await httpio.simple(writer, 403, "not from another site\n")
        if path == "/stats" and head.method == "GET":
            body = json.dumps(await self.service.stats(), indent=2, sort_keys=True) + "\n"
            return await httpio.simple(writer, 200, body, ctype="application/json")
        if path == "/dashboard.json" and head.method == "GET":
            return await httpio.write_response(writer, 200, [("Content-Type", "application/json"), *PAGE_HEADERS],
                                               await self.dashboard.figures(), keep_alive=False)
        if path == "/dashboard/detail.json" and head.method == "GET":
            body = await self.dashboard.detail(q.get("card", ""), q.get("row", ""))
            if body is None:
                return await httpio.simple(writer, 404, "no details for this row\n")
            return await httpio.write_response(writer, 200, [("Content-Type", "application/json"), *PAGE_HEADERS],
                                               body, keep_alive=False)
        if path == "/dashboard/action.json" and head.method in ("GET", "POST"):
            card, row = q.get("card", ""), q.get("row", "")
            if head.method == "POST":
                status, answer = await self.dashboard.ask(card, row, q.get("action", ""))
            else:
                answer = await self.dashboard.action(card, row)
                status, answer = (200, answer) if answer else (404, {"text": "Nothing was asked for."})
            return await httpio.write_response(writer, status, [("Content-Type", "application/json"), *PAGE_HEADERS],
                                               json.dumps(answer).encode(), keep_alive=False)
        if path == "/logs.json" and head.method == "GET":
            from . import __version__
            number = {k: int(q[k]) for k in ("limit", "offset") if q.get(k, "").isdecimal() and len(q[k]) < 10}
            words = {k: q.get(k, "") for k in ("program", "level", "text", "since", "until")}
            try:
                found = await asyncio.to_thread(self.events.query, **words, **number)
            except ValueError:
                return await httpio.simple(writer, 400, "since and until must be ISO 8601 times\n")
            found["version"] = __version__
            return await httpio.write_response(writer, 200, [("Content-Type", "application/json"), *PAGE_HEADERS],
                                               json.dumps(found).encode(), keep_alive=False)
        if path == "/debug/memory" and head.method == "GET":
            body = json.dumps(self._memory(), indent=1) + "\n"
            return await httpio.simple(writer, 200, body, ctype="application/json")
        if path == "/ca.pem" and head.method == "GET":
            return await httpio.write_response(writer, 200, [("Content-Type", "application/x-pem-file")],
                                               self.ca.cert_pem, keep_alive=False)
        if path == "/purge" and head.method == "POST":
            try:
                key = bytes.fromhex(q["key"]) if q.get("key") else None
            except ValueError:
                return await httpio.simple(writer, 400, "key must be hex\n")
            if not (q.get("source") or q.get("host") or key or q.get("all") == "1"):
                return await httpio.simple(writer, 400, "give source=, host=, key= or all=1\n")
            n = await self.service.store.purge(source=q.get("source"), host=q.get("host"), key=key,
                                               everything=q.get("all") == "1")
            return await httpio.simple(writer, 200, json.dumps({"deleted": n}) + "\n", ctype="application/json")
        if path == "/prune" and head.method == "POST":
            n = await self.service.prune()
            return await httpio.simple(writer, 200, json.dumps({"deleted": n}) + "\n", ctype="application/json")
        return await httpio.simple(writer, 404, "not found\n")
