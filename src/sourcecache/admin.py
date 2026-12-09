"""Admin endpoint: health, statistics, purge, prune and the CA certificate.

    GET  /healthz                   "ok" (never needs the token)
    GET  /stats                     JSON: per-source hits, misses, upstream requests saved, stored
                                    entries and bytes; per-interface requests, 429s, errors; resting hosts
    GET  /ca.pem                    the CA certificate tools must trust
    POST /purge?source=NAME         delete cached answers by source, host or key (hex), or all=1
         /purge?host=HOST
         /purge?key=HEX
         /purge?all=1
    POST /prune                     delete expired answers now

With ``admin.token`` set, every path but /healthz needs ``Authorization: Bearer <token>``.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
from urllib.parse import parse_qs, urlsplit

from . import httpio
from .certs import Authority
from .config import Config
from .service import CacheService

log = logging.getLogger(__name__)


class AdminServer:
    def __init__(self, config: Config, service: CacheService, authority: Authority):
        self.config = config
        self.service = service
        self.ca = authority
        self.server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        if not self.config.admin_listen:
            return
        host, port = self.config.admin_listen
        self.server = await asyncio.start_server(self._client, host, port)
        log.info("admin endpoint on http://%s:%d/", host, port)

    async def close(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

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
        except Exception:
            log.exception("admin request failed")
            try:
                await httpio.simple(writer, 500, "internal error\n")
            except Exception:  # noqa: BLE001
                pass
        finally:
            writer.close()

    async def _route(self, head: httpio.RequestHead, writer) -> None:
        parts = urlsplit(head.target)
        path, q = parts.path, {k: v[-1] for k, v in parse_qs(parts.query).items()}
        if path == "/healthz":
            return await httpio.simple(writer, 200, "ok\n")
        if not self._authorized(head):
            return await httpio.simple(writer, 401, "token required\n", extra=[("WWW-Authenticate", "Bearer")])
        if path == "/stats" and head.method == "GET":
            body = json.dumps(await self.service.stats(), indent=2, sort_keys=True) + "\n"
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
