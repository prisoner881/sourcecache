"""The listeners the tools talk to.

* Proxy listener (``listen.proxy``): an HTTP proxy for ``HTTPS_PROXY`` /
  ``HTTP_PROXY``. CONNECTs to cached hosts are decrypted with a certificate from
  the private CA and answered by the cache; CONNECTs to every other host are
  tunnelled untouched (or refused, with ``passthrough: reject``). Plain-HTTP
  requests to cached hosts are answered by the cache too.
* TLS listener (``listen.tls``): for tools redirected with hostname overrides
  (/etc/hosts, Kubernetes hostAliases) instead of proxy settings. The
  certificate is chosen from the client's SNI and the upstream host from the
  Host header.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from urllib.parse import urlsplit

import httpx

from . import httpio
from .certs import Authority
from .config import Config
from .service import CacheService, ClientRequest

log = logging.getLogger(__name__)

TUNNEL_IDLE = 600.0


def _split_target(target: str) -> tuple[str, str]:
    path, _, query = target.partition("?")
    return path or "/", query


def _host_port(value: str, default_port: int) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit() and host:
        return host, int(port)
    return value, default_port


class ProxyServer:
    def __init__(self, config: Config, service: CacheService, authority: Authority):
        self.config = config
        self.service = service
        self.ca = authority
        self.servers: list[asyncio.base_events.Server] = []
        self._direct = httpx.AsyncClient(trust_env=False, follow_redirects=False,
                                         timeout=httpx.Timeout(config.read_timeout, connect=config.connect_timeout))

    async def start(self) -> None:
        if self.config.proxy_listen:
            host, port = self.config.proxy_listen
            self.servers.append(await asyncio.start_server(self._proxy_client, host, port, limit=httpio.MAX_HEAD))
            log.info("proxy listening on %s:%d", host, port)
        if self.config.tls_listen:
            host, port = self.config.tls_listen
            ctx = self.ca.sni_context()
            self.servers.append(await asyncio.start_server(self._tls_client, host, port, ssl=ctx,
                                                           limit=httpio.MAX_HEAD, ssl_handshake_timeout=30))
            log.info("TLS listener on %s:%d (host from SNI / Host header)", host, port)

    async def close(self) -> None:
        for s in self.servers:
            s.close()
        for s in self.servers:
            await s.wait_closed()
        await self._direct.aclose()

    # -- proxy listener ----------------------------------------------------------------
    async def _proxy_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await httpio.read_head(reader)
            if head is None:
                return
            if head.method == "CONNECT":
                await self._connect(head, reader, writer)
            elif head.target.lower().startswith("http://"):
                await self._plain_http(head, reader, writer)
            else:
                await httpio.simple(writer, 400, "sourcecache is a proxy: send absolute URLs or CONNECT\n")
        except httpio.BadRequest as e:
            await _try(httpio.simple(writer, 400, f"sourcecache: {e}\n"))
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        except Exception:
            log.exception("proxy connection failed")
        finally:
            await _close(writer)

    async def _connect(self, head: httpio.RequestHead, reader, writer) -> None:
        host, port = _host_port(head.target, 443)
        host = host.lower().rstrip(".")
        if self.config.intercepts(host):
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await writer.start_tls(self.ca.context_for(host))
            await self._serve(reader, writer, "https", host, port, fixed_host=True)
            return
        if self.config.passthrough == "reject":
            await httpio.simple(writer, 403, f"sourcecache: {host} is not a cached source\n")
            return
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port),
                                                          self.config.connect_timeout)
        except (OSError, TimeoutError) as e:
            await httpio.simple(writer, 502, f"sourcecache: cannot reach {host}:{port} ({type(e).__name__})\n")
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await _pipe_both(reader, writer, up_reader, up_writer)

    async def _plain_http(self, head: httpio.RequestHead, reader, writer) -> None:
        """Absolute-form requests (HTTP_PROXY): one request per loop turn, keep-alive."""
        while head is not None:
            parts = urlsplit(head.target)
            host = (parts.hostname or "").lower()
            body = await httpio.read_body(reader, writer, head)
            if self.config.intercepts(host):
                req = ClientRequest(head.method, "http", host, parts.port, parts.path or "/", parts.query,
                                    head.headers, body)
                ans = await self.service.handle(req)
                await httpio.write_response(writer, ans.status, ans.headers, ans.body, reason=ans.reason,
                                            keep_alive=head.keep_alive, head_only=head.method == "HEAD")
            elif self.config.passthrough == "reject":
                await httpio.simple(writer, 403, f"sourcecache: {host} is not a cached source\n",
                                    keep_alive=head.keep_alive)
            elif not await self._direct_http(head, body, writer):
                return
            if not head.keep_alive:
                return
            head = await httpio.read_head(reader)
            if head is not None and not head.target.lower().startswith("http://"):
                await httpio.simple(writer, 400, "sourcecache: expected an absolute http:// URL\n")
                return

    async def _direct_http(self, head: httpio.RequestHead, body: bytes, writer) -> bool:
        """Relay a request for an uncached plain-HTTP host. False: the connection was closed.

        When the site cannot be reached, the client's connection is closed without an
        answer, as a direct connection would fail. A made-up 502 would look like the
        site's own answer: tools such as domainfinder take any HTTP status as a live site.
        """
        from .outbound import DROP_REQUEST, DROP_RESPONSE
        hdrs = [(k, v) for k, v in head.headers if k.lower() not in DROP_REQUEST]
        try:
            r = await self._direct.request(head.method, head.target, headers=hdrs, content=body or None)
        except httpx.HTTPError as e:
            log.debug("pass-through %s %s: %s", head.method, head.target, type(e).__name__)
            writer.close()
            return False
        out = [(k, v) for k, v in r.headers.multi_items() if k.lower() not in DROP_RESPONSE]
        await httpio.write_response(writer, r.status_code, out, r.content, reason=r.reason_phrase,
                                    keep_alive=head.keep_alive, head_only=head.method == "HEAD")
        return True

    # -- decrypted requests (after CONNECT, or on the TLS listener) ---------------------
    async def _serve(self, reader, writer, scheme: str, host: str | None, port: int, fixed_host: bool) -> None:
        while True:
            head = await httpio.read_head(reader)
            if head is None:
                return
            req_host = host
            if not fixed_host:
                hh = head.header("host")
                if not hh:
                    await httpio.simple(writer, 400, "sourcecache: Host header required\n")
                    return
                req_host, _ = _host_port(hh, port)
                req_host = req_host.lower().rstrip(".")
                if not self.config.intercepts(req_host):
                    await httpio.simple(writer, 421, f"sourcecache: {req_host} is not a cached source\n")
                    return
            target = head.target
            if target.lower().startswith(("http://", "https://")):
                parts = urlsplit(target)
                target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            path, query = _split_target(target)
            body = await httpio.read_body(reader, writer, head)
            req = ClientRequest(head.method, scheme, req_host, port, path, query, head.headers, body)
            ans = await self.service.handle(req)
            await httpio.write_response(writer, ans.status, ans.headers, ans.body, reason=ans.reason,
                                        keep_alive=head.keep_alive, head_only=head.method == "HEAD")
            if not head.keep_alive:
                return

    async def _tls_client(self, reader, writer) -> None:
        try:
            await self._serve(reader, writer, "https", None, 443, fixed_host=False)
        except httpio.BadRequest as e:
            await _try(httpio.simple(writer, 400, f"sourcecache: {e}\n"))
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        except Exception:
            log.exception("TLS connection failed")
        finally:
            await _close(writer)


async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await asyncio.wait_for(src.read(65536), TUNNEL_IDLE)
            if not data:
                break
            dst.write(data)
            await dst.drain()
    except (ConnectionError, TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except (OSError, RuntimeError):
            pass


async def _pipe_both(cr, cw, ur, uw) -> None:
    try:
        await asyncio.gather(_pipe(cr, uw), _pipe(ur, cw))
    finally:
        await _close(uw)


async def _try(coro) -> None:
    try:
        await coro
    except Exception:  # noqa: BLE001 - best effort on a broken connection
        pass


async def _close(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 5)
    except Exception:  # noqa: BLE001
        pass
