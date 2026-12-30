"""The listeners the tools talk to.

* Proxy listener (``listen.proxy``): an HTTP proxy for ``HTTPS_PROXY`` /
  ``HTTP_PROXY``. CONNECTs to cached hosts are decrypted with a certificate from
  the private CA and answered by the cache. Plain-HTTP requests to cached hosts
  are answered by the cache too. Every other host is refused, never relayed: a
  tool's requests to its targets' own websites must not pass through here.
  ``CONNECT <server>:43`` is a WHOIS question, answered by the WHOIS cache.
* TLS listener (``listen.tls``): for tools redirected with hostname overrides
  (/etc/hosts, Kubernetes hostAliases) instead of proxy settings. The
  certificate is chosen from the client's SNI and the upstream host from the
  Host header.
"""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import logging
import re
import ssl
from urllib.parse import urlsplit

from . import fresh, httpio, uselog
from .certs import Authority
from .config import Config
from .service import CacheService, ClientRequest

log = logging.getLogger(__name__)

HOSTNAME = re.compile(r"(?=.{1,253}$)[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+$", re.IGNORECASE)
SOURCE_LANE, WEB_LANE = "source", "web"  # the proxy port (sources only) and the web port (any site)
REFUSED = "(refused)"  # in the statistics: requests that were not for a source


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
    def __init__(self, config: Config, service: CacheService, authority: Authority, whois=None):
        self.config = config
        self.service = service
        self.ca = authority
        self.whois = whois
        self.servers: list[asyncio.base_events.Server] = []
        self._refused_hosts: set[str] = set()

    async def start(self) -> None:
        seen = self.service.pool.connections.counted
        if self.config.proxy_listen:
            host, port = self.config.proxy_listen
            self.servers.append(await asyncio.start_server(seen(self._proxy_client), host, port, limit=httpio.MAX_HEAD))
            log.info("proxy listening on %s:%d", host, port)
        if self.config.web_listen:
            host, port = self.config.web_listen
            self.servers.append(await asyncio.start_server(seen(functools.partial(self._proxy_client, lane=WEB_LANE)),
                                                           host, port, limit=httpio.MAX_HEAD))
            log.info("web port listening on %s:%d (any site's pages)", host, port)
        if self.config.tls_listen:
            host, port = self.config.tls_listen
            ctx = self.ca.sni_context()
            self.servers.append(await asyncio.start_server(seen(self._tls_client), host, port, ssl=ctx,
                                                           limit=httpio.MAX_HEAD, ssl_handshake_timeout=30))
            log.info("TLS listener on %s:%d (host from SNI / Host header)", host, port)

    async def close(self) -> None:
        await httpio.stop_servers(self.servers)

    def _refuse(self, host: str) -> None:
        """Count a request for something that is not a source; log each host once."""
        mm = self.service.m(REFUSED)
        mm.requests += 1
        mm.errors += 1
        if host not in self._refused_hosts and len(self._refused_hosts) < 10_000:
            self._refused_hosts.add(host)
            log.warning("refused %s: not a source. Send only source requests through sourcecache", host)

    # -- proxy listener ----------------------------------------------------------------
    async def _proxy_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                            lane: str = SOURCE_LANE) -> None:
        try:
            head = await httpio.read_head(reader)
            if head is None:
                return
            uselog.CALLER.set(uselog.caller(head.header("proxy-authorization")))
            if head.method == "CONNECT":
                await self._connect(head, reader, writer, lane)
            elif head.target.lower().startswith("http://"):
                await self._plain_http(head, reader, writer, lane)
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

    async def _connect(self, head: httpio.RequestHead, reader, writer, lane: str = SOURCE_LANE) -> None:
        host, port = _host_port(head.target, 443)
        host = host.lower().rstrip(".")
        if lane == WEB_LANE:  # any site's pages over HTTPS; WHOIS and sources have their own port
            if port == 43 or not (HOSTNAME.match(host) or _is_ip(host)):
                await httpio.simple(writer, 400, f"sourcecache: {host}:{port} is not a web site\n")
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await writer.start_tls(self.ca.context_for(host))
            await self._serve(reader, writer, "https", host, port, fixed_host=True, lane=lane)
            return
        if port == 43 and self.whois is not None:
            if not HOSTNAME.match(host):  # domainfinder once asked for "status:"
                await httpio.simple(writer, 400, f"sourcecache: {host!r} is not a WHOIS server\n")
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            try:
                await self.whois.converse(host, reader, writer, fresh.from_headers(head.headers))
            except ValueError:  # not a WHOIS query
                pass
            return
        if self.config.intercepts(host):
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await writer.start_tls(self.ca.context_for(host))
            await self._serve(reader, writer, "https", host, port, fixed_host=True)
            return
        self._refuse(host)
        await httpio.simple(writer, 403, f"sourcecache: {host} is not a source\n")

    async def _plain_http(self, head: httpio.RequestHead, reader, writer, lane: str = SOURCE_LANE) -> None:
        """Absolute-form requests (HTTP_PROXY): one request per loop turn, keep-alive.

        A request that is not for a source gets no answer, only a closed connection: a 403 from
        here would look like the site's own, and tools take any HTTP status as a live site.
        """
        while head is not None:
            parts = urlsplit(head.target)
            host = (parts.hostname or "").lower()
            body = await httpio.read_body(reader, writer, head)
            if lane == WEB_LANE or self.config.is_source_request(host, parts.path or "/"):
                req = ClientRequest(head.method, "http", host, parts.port, parts.path or "/", parts.query,
                                    head.headers, body, lane=lane)
                ans = await self.service.handle(req)
                await httpio.write_response(writer, ans.status, ans.headers, ans.body, reason=ans.reason,
                                            keep_alive=head.keep_alive, head_only=head.method == "HEAD")
            else:
                self._refuse(host)
                return
            if not head.keep_alive:
                return
            head = await httpio.read_head(reader)
            if head is not None and not head.target.lower().startswith("http://"):
                await httpio.simple(writer, 400, "sourcecache: expected an absolute http:// URL\n")
                return

    # -- decrypted requests (after CONNECT, or on the TLS listener) ---------------------
    async def _serve(self, reader, writer, scheme: str, host: str | None, port: int, fixed_host: bool,
                     lane: str = SOURCE_LANE) -> None:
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
            if lane != WEB_LANE and not self.config.is_source_request(req_host, path):
                self._refuse(req_host)
                return
            req = ClientRequest(head.method, scheme, req_host, port, path, query, head.headers, body, lane=lane)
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


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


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
        # A client that drops a TLS connection without closing it properly leaves the TLS layer waiting
        # for the other side's close: abort, so the connection and its buffers are freed now
        try:
            writer.transport.abort()
        except Exception:  # noqa: BLE001
            pass
