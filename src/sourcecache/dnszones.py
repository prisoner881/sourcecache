"""DNS sources: zones that are really databases (Team Cymru's IP-to-network lookups).

A public resolver asks such a zone from its own address, so for questions below a configured
zone (``dns.zones``) sourcecache asks the zone's own name servers directly, from the outbound
interfaces in turn, and caches the answer for its records' TTL. Two ways in:

- ``dns.listeners``: a DNS server (UDP and TCP) to point a tool's resolver setting at. Questions
  outside the zones are asked at the system's resolver (``dns.forward``) and cached for their
  records' TTL ("no such name": the SOA's, at most 3 hours). sourcecache never asks the name
  servers of ordinary names itself.
- DNS over HTTPS through the proxy: questions below a zone are answered here instead.

Whatever goes wrong with a zone (its servers do not answer, refuse, fail), the question goes to
the ordinary resolver instead, so a tool never gets less than it would without sourcecache.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import socket
import struct
import time

import dns.asyncresolver
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from . import fresh, httpio, keys, ttl as ttlmod
from .config import Config, DnsZone, Limits
from .outbound import AllInterfacesResting, OutboundPool, UpstreamError
from .store import Entry

log = logging.getLogger(__name__)

SOURCE = "dns"
ORDINARY = "dns_lookup"  # names outside the zones
DIRECT = "dns_direct"  # questions a tool puts to one particular server (a domain's own, its registry's)
DIRECT_OPTION = 65431  # EDNS option (local-use range): port (2 bytes) + IPv4 address of the server to ask
DIRECT_NEGATIVE_TTL = 3600.0  # a reply without records (a referral without TTLs, an empty answer)
PAYLOAD = 1232  # EDNS UDP size that is not fragmented on the way
SERVERS_TTL = 3600.0
FORWARD_TIMEOUT = 8.0
STALE_TTL = 30  # RFC 8767: the TTL of an expired answer given when the resolver fails
RESEND = 2.0
FAILURES_BEFORE_PAUSE = 2  # questions in a row a zone's servers failed
PAUSE = 60.0  # then the ordinary resolver answers at once for this long
NEGATIVE_MAX = 3 * 3600.0  # RFC 2308: "no such name" for at most three hours
_NOT_LOOKUPS = {dns.rdatatype.ANY, dns.rdatatype.AXFR, dns.rdatatype.IXFR}


def system_resolver() -> str:
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "127.0.0.1"



class _Unreadable(Exception):
    """The ordinary resolver's reply is not one dnspython can read."""

class DnsZones:
    """Answers questions below the configured zones, from the cache or the zones' own servers."""

    def __init__(self, config: Config, service, pool: OutboundPool):
        self.config, self.service, self.pool = config, service, pool
        self.forward = config.dns_forward or (system_resolver(), 53)
        self._zones = {dns.name.from_text(z): zone for zone in config.dns_zones for z in zone.zones}
        self._servers: dict[dns.name.Name, tuple[float, list[tuple[str, int]]]] = {}
        self._turn = itertools.count()
        self._failures: dict[dns.name.Name, int] = {}
        self._paused: dict[dns.name.Name, float] = {}  # monotonic: until when a zone's servers are left alone

    def zone_for(self, name: dns.name.Name) -> tuple[dns.name.Name, DnsZone] | None:
        while True:
            if name in self._zones:  # names compare without regard to case
                return name, self._zones[name]
            if len(name) <= 1:
                return None
            name = name.parent()

    async def answer(self, query: dns.message.Message) -> dns.message.Message | None:
        """The reply to ``query``, or None: ask the ordinary resolver."""
        if query.opcode() != dns.opcode.QUERY or len(query.question) != 1:
            return None
        q = query.question[0]
        found = self.zone_for(q.name)
        if (found is None or q.rdclass != dns.rdataclass.IN or q.rdtype in _NOT_LOOKUPS
                or (q.rdtype == dns.rdatatype.DS and q.name == found[0])):  # DS is the parent zone's
            return None
        origin, zone = found
        dnssec = bool(query.ednsflags & dns.flags.DO)
        request = (f"dns://{origin.to_text(True).lower()}/{q.name.to_text(True).lower()}/"
                   f"{dns.rdatatype.to_text(q.rdtype)}{'?dnssec' if dnssec else ''}")
        key = keys.dns_key(request)
        mm = self.service.m(SOURCE)
        mm.requests += 1
        try:
            entry = await self.service.store.get(key)
        except Exception:
            log.exception("cache read failed; asking the zone's servers")
            entry = None
        if fresh.outdated(entry, fresh.from_dns(query)):  # the tool asked for fresh data
            mm.refreshed += 1
            entry = None
        if entry is not None:
            mm.hits += 1
            body, age = entry.body, entry.age
        else:
            if time.monotonic() < self._paused.get(origin, 0.0):
                mm.bypass += 1
                return None
            try:
                body, _ = await self.service.coalesce(
                    key, mm, lambda: self._fill(origin, zone, q.name, q.rdtype, dnssec, request, key))
                self._failures.pop(origin, None)
            except Exception as e:  # noqa: BLE001 - the ordinary resolver can still answer
                mm.errors += 1
                self._failures[origin] = self._failures.get(origin, 0) + 1
                if self._failures[origin] >= FAILURES_BEFORE_PAUSE:
                    self._paused[origin] = time.monotonic() + PAUSE  # after it, one failure pauses again
                log.info("%s: %s; asking the ordinary resolver", request, e or type(e).__name__)
                return None
            age = 0.0
        return self._reply(query, body, int(age))

    @staticmethod
    def _reply(query: dns.message.Message, body: bytes, age: int, stale: bool = False) -> dns.message.Message:
        stored = dns.message.from_wire(body)
        reply = dns.message.make_response(query, recursion_available=True, our_payload=PAYLOAD)
        reply.set_rcode(stored.rcode())
        if stored.flags & dns.flags.AD and (query.flags & dns.flags.AD or query.ednsflags & dns.flags.DO):
            reply.flags |= dns.flags.AD
        for mine, theirs in ((reply.answer, stored.answer), (reply.authority, stored.authority)):
            for rrset in theirs:
                rrset.ttl = STALE_TTL if stale else max(0, rrset.ttl - age)
                mine.append(rrset)
        return reply

    # -- ordinary names ------------------------------------------------------------------
    async def ordinary(self, query: dns.message.Message, relay) -> dns.message.Message | None:
        """The reply to a question outside the zones, from the cache or the ordinary resolver (asked with
        ``relay(wire, tcp)``). None: not a plain lookup, to be relayed as it is."""
        if query.opcode() != dns.opcode.QUERY or len(query.question) != 1 or not query.flags & dns.flags.RD:
            return None
        q = query.question[0]
        if q.rdclass != dns.rdataclass.IN or q.rdtype in _NOT_LOOKUPS or any(
                o.otype == dns.edns.OptionType.ECS for o in query.options):  # an answer for one client's network
            return None
        dnssec, cd = bool(query.ednsflags & dns.flags.DO), query.flags & dns.flags.CD
        request = (f"dns:///{q.name.to_text(True).lower()}/{dns.rdatatype.to_text(q.rdtype)}"
                   f"{'?dnssec' if dnssec else ''}{'?cd' if cd else ''}")
        key = keys.dns_key(request)
        mm = self.service.m(ORDINARY)
        mm.requests += 1
        try:
            entry = await self.service.store.get(key)
        except Exception:
            log.exception("cache read failed; asking the resolver")
            entry = None
        if fresh.outdated(entry, fresh.from_dns(query)):  # the tool asked for fresh data
            mm.refreshed += 1
            entry = None
        if entry is not None:
            mm.hits += 1
            return self._reply(query, entry.body, int(entry.age))

        async def fill() -> bytes:
            mm.upstream += 1
            ask = dns.message.make_query(q.name, q.rdtype, use_edns=0, payload=PAYLOAD, want_dnssec=dnssec,
                                         flags=dns.flags.RD | dns.flags.AD | cd)
            wire = ask.to_wire()
            body = await relay(wire, False)
            try:
                got = dns.message.from_wire(body, raise_on_truncation=False, ignore_trailing=True)
                if got.flags & dns.flags.TC:
                    body = await relay(wire, True)
                    got = dns.message.from_wire(body)
            except dns.exception.DNSException as e:  # a reply dnspython cannot read: pass the client's own
                mm.not_stored["unreadable reply"] += 1  # question through as it is
                raise _Unreadable(str(e)) from e
            if not ask.is_response(got):
                raise UpstreamError("the resolver's reply does not match the question")
            info = ttlmod.from_dns_wire(body)
            life = min(info.ttl or 0.0, self.config.dns_max_ttl, NEGATIVE_MAX if info.negative else float("inf"))
            if not info.ok or life < 1:
                mm.not_stored[info.reason or "no TTL"] += 1
                return body
            if _blocklist_refusal(got):
                mm.not_stored["a blocklist's refusal code"] += 1
                return body
            now = time.time()
            try:
                await self.service.store.put(Entry(
                    key=key, source=ORDINARY, host="", request=request, status=200, headers=[], body=body,
                    fetched_at=now, expires_at=now + life, negative=info.negative))
                mm.stored += 1
            except Exception:
                log.exception("cache write failed for %s", request)
            return body
        try:
            body, _ = await self.service.coalesce(key, mm, fill)
        except _Unreadable as e:
            log.info("DNS %s: the resolver's reply cannot be read (%s); relaying the question as it is", request, e)
            return None
        except (OSError, TimeoutError, asyncio.IncompleteReadError) as e:
            stale = await self._stale(query, key, request, f"no answer ({type(e).__name__})")
            if stale is None:
                raise
            return stale
        if dns.message.from_wire(body, ignore_trailing=True).rcode() == dns.rcode.SERVFAIL:
            stale = await self._stale(query, key, request, "SERVFAIL")
            if stale is not None:
                return stale
        return self._reply(query, body, 0)

    async def _stale(self, query: dns.message.Message, key: bytes, request: str,
                     why: str) -> dns.message.Message | None:
        """RFC 8767: when the resolver fails, an answer that expired at most dns.stale_for ago, with a short TTL."""
        try:
            entry = await self.service.store.get(key, stale_for=self.config.dns_stale_for)
        except Exception:
            log.exception("cache read failed")
            return None
        if entry is None:
            return None
        self.service.m(ORDINARY).stale += 1
        log.info("DNS %s: %s; answering with the copy from %.1f hours ago", request, why, entry.age / 3600)
        return self._reply(query, entry.body, int(entry.age), stale=entry.expires_at <= time.time())

    # -- asking the zone's servers -------------------------------------------------------
    # -- questions for one particular server ----------------------------------------------
    async def directed(self, query: dns.message.Message, server: tuple[str, int]) -> dns.message.Message:
        """The reply of ``server`` itself to the question, as it gave it (flags, authority section and all),
        from the cache or asked from an outbound interface. Tools ask a domain's own nameservers whether
        they are authoritative, and its registry's for the delegation: the answer depends on the server,
        so it is cached per server. The option is echoed back, so the tool knows the cache asked."""
        q = query.question[0]
        rd, dnssec = bool(query.flags & dns.flags.RD), bool(query.ednsflags & dns.flags.DO)
        request = (f"dns://{server[0]}:{server[1]}/{q.name.to_text(True).lower()}/{dns.rdatatype.to_text(q.rdtype)}"
                   f"{'?rd' if rd else ''}{'?dnssec' if dnssec else ''}")
        key = keys.dns_key(request)
        mm = self.service.m(DIRECT)
        mm.requests += 1
        try:
            entry = await self.service.store.get(key)
        except Exception:
            log.exception("cache read failed; asking the server")
            entry = None
        if fresh.outdated(entry, fresh.from_dns(query)):  # the tool asked for fresh data
            mm.refreshed += 1
            entry = None
        if entry is not None:
            mm.hits += 1
            return _as_reply_to(query, entry.body, server)
        try:
            body, _ = await self.service.coalesce(
                key, mm, lambda: self._fill_directed(server, q.name, q.rdtype, rd, dnssec, request, key))
        except (OSError, TimeoutError, UpstreamError, dns.exception.DNSException) as e:
            try:
                entry = await self.service.store.get(key, stale_for=self.config.dns_stale_for)
            except Exception:
                entry = None
            if entry is None:
                mm.errors += 1
                raise UpstreamError(f"{server[0]}: {e}") from e
            mm.stale += 1
            log.info("DNS %s: %s; answering with the copy from %.1f hours ago", request, e, entry.age / 3600)
            return _as_reply_to(query, entry.body, server)
        return _as_reply_to(query, body, server)

    async def _fill_directed(self, server: tuple[str, int], name, rdtype, rd: bool, dnssec: bool, request: str,
                             key: bytes) -> bytes:
        mm = self.service.m(DIRECT)
        host = server[0]
        if len(self.pool.web_hosts) < 500_000:  # thousands of nameservers: left out of what is learned, like sites
            self.pool.web_hosts.add(host)
        limits = Limits(concurrency=4, interval=0.0)
        tried: set[str] = set()
        why = "no answer"
        for _ in range(3):
            try:
                iface = await self.pool.acquire(host, limits, tried)
            except AllInterfacesResting as e:
                raise UpstreamError(f"{why}; every interface is resting for {host}") from e
            tried.add(iface.name)
            mm.upstream += 1
            try:
                reply = await self._ask(iface, server, name, rdtype, dnssec, recursion=rd)
            except (OSError, TimeoutError, UpstreamError, dns.exception.DNSException) as e:
                iface.errors += 1
                why = f"{type(e).__name__}"
                self.pool.refused(host, iface, 15.0, kind="connect_error", retry_from="default", detail=why,
                                  source=DIRECT)
                continue
            finally:
                await self.pool.release(host, iface)
            # A REFUSED reply is the server's answer, not a block on this address: a nameserver refuses
            # questions about zones it does not serve (a lame delegation), the same from every address.
            # The tool reads it as "not authoritative"; it is not stored, nor counted against the interface.
            self.pool.note(host, iface, "ok")
            body = reply.to_wire(max_size=65535)
            ttls = [rrset.ttl for section in (reply.answer, reply.authority) for rrset in section]
            life = min(min(ttls) if ttls else DIRECT_NEGATIVE_TTL, self.config.dns_max_ttl)
            if reply.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) and life >= 1:
                now = time.time()
                try:
                    await self.service.store.put(Entry(
                        key=key, source=DIRECT, host=host, request=request, status=200, headers=[], body=body,
                        fetched_at=now, expires_at=now + life, negative=not reply.answer))
                    mm.stored += 1
                except Exception:
                    log.exception("cache write failed for %s", request)
            else:
                mm.not_stored[dns.rcode.to_text(reply.rcode())] += 1
            return body
        raise UpstreamError(why)

    async def _name_servers(self, origin: dns.name.Name, zone: DnsZone) -> list[tuple[str, int]]:
        if zone.servers:
            return zone.servers
        have = self._servers.get(origin)
        if have and time.monotonic() - have[0] < SERVERS_TTL:
            return have[1]
        r = dns.asyncresolver.Resolver(configure=False)
        r.nameservers, r.port, r.lifetime = [self.forward[0]], self.forward[1], 5.0
        found: list[tuple[str, int]] = []
        try:
            for ns in await r.resolve(origin, "NS"):
                try:
                    found += [(a.to_text(), 53) for a in await r.resolve(ns.target, "A")]
                except dns.exception.DNSException:
                    continue
        except dns.exception.DNSException as e:
            if not have:
                raise UpstreamError(f"cannot find the name servers of {origin}: {e}") from e
        if found:
            self._servers[origin] = (time.monotonic(), found)
            return found
        if have:
            return have[1]  # better than nothing: they rarely change
        raise UpstreamError(f"{origin} has no name servers with an IPv4 address")

    async def _fill(self, origin, zone: DnsZone, name, rdtype, dnssec: bool, request: str, key: bytes) -> bytes:
        mm = self.service.m(SOURCE)
        host = origin.to_text(True).lower()
        servers = await self._name_servers(origin, zone)
        tried: set[str] = set()
        why = "no answer"
        for _ in range(3):
            try:
                iface = await self.pool.acquire(host, zone.limits, tried)
            except AllInterfacesResting as e:
                raise UpstreamError(f"{why}; every interface is resting for {host}") from e
            tried.add(iface.name)
            mm.upstream += 1
            server = servers[next(self._turn) % len(servers)]
            try:
                reply = await self._ask(iface, server, name, rdtype, dnssec)
            except (OSError, TimeoutError, UpstreamError, dns.exception.DNSException) as e:
                iface.errors += 1
                why = f"{type(e).__name__} asking {server[0]}"
                self.pool.refused(host, iface, 15.0, kind="connect_error", retry_from="default", detail=why,
                                  source=SOURCE)
                continue
            finally:
                await self.pool.release(host, iface)
            rcode = reply.rcode()
            if rcode == dns.rcode.REFUSED:
                why = f"{server[0]} refused"
                self.pool.refused(host, iface, self.config.default_cooldown, kind="blocked", retry_from="default",
                                  detail=why, source=SOURCE)
                continue
            if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) or not (reply.flags & dns.flags.AA):
                why = f"{server[0]} answered {dns.rcode.to_text(rcode)}" + (
                    "" if reply.flags & dns.flags.AA else " without authority")
                self.pool.note(host, iface, "server_error")
                continue
            self.pool.note(host, iface, "ok")
            body = reply.to_wire(max_size=65535)
            info = ttlmod.from_dns_wire(body)
            life = min(zone.negative_ttl if info.negative else zone.ttl, self.config.max_ttl,
                       info.ttl if info.ttl is not None else 0.0)
            if info.ok and life >= 1:
                now = time.time()
                try:
                    await self.service.store.put(Entry(
                        key=key, source=SOURCE, host=host, request=request, status=200, headers=[], body=body,
                        fetched_at=now, expires_at=now + life, negative=info.negative))
                    mm.stored += 1
                except Exception:
                    log.exception("cache write failed for %s", request)
            else:
                mm.not_stored["no TTL"] += 1
            return body
        raise UpstreamError(why)

    async def _ask(self, iface, server, name, rdtype, dnssec, recursion: bool = False) -> dns.message.Message:
        q = dns.message.make_query(name, rdtype, use_edns=0, payload=PAYLOAD, want_dnssec=dnssec,
                                   flags=dns.flags.RD if recursion else 0)  # the zone's own server: no recursion
        wire = q.to_wire()

        def ours(data: bytes) -> bool:
            try:
                return q.is_response(dns.message.from_wire(data, ignore_trailing=True, raise_on_truncation=False))
            except dns.exception.DNSException:
                return False

        data = await self.pool.udp(iface, server[0], server[1], wire, ours, self.config.dns_timeout)
        reply = dns.message.from_wire(data, raise_on_truncation=False)
        if reply.flags & dns.flags.TC:
            reader, writer = await self.pool.open_tcp(iface, server[0], server[1], self.config.dns_timeout)
            try:
                data = await _tcp_exchange(reader, writer, wire, 2 * self.config.dns_timeout)
            finally:
                writer.close()
            if not ours(data):
                raise UpstreamError("the TCP reply does not match the question")
            reply = dns.message.from_wire(data)
        return reply


async def _tcp_exchange(reader, writer, wire: bytes, timeout: float) -> bytes:
    writer.write(struct.pack("!H", len(wire)) + wire)
    await writer.drain()
    size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout))[0]
    return await asyncio.wait_for(reader.readexactly(size), timeout)


class DnsServer:
    """The listeners: questions below the zones and other plain lookups are answered from the cache
    or asked upstream; anything else is relayed unchanged."""

    def __init__(self, config: Config, zones: DnsZones):
        self.config, self.zones = config, zones
        self.forward = zones.forward
        self._udp: list[asyncio.DatagramTransport] = []
        self._tcp: list[asyncio.Server] = []
        self._tasks: set[asyncio.Task] = set()

    async def start(self) -> None:
        for host, port in self.config.dns_listeners:
            if (host, port) == self.forward:
                raise ValueError(f"dns.listeners: {host}:{port} is also the resolver questions are relayed to; "
                                 f"set dns.forward to another one")
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(lambda: _Udp(self), local_addr=(host, port))
            self._udp.append(transport)
            self._tcp.append(await asyncio.start_server(self.zones.pool.connections.counted(self._client), host, port))
            log.info("DNS listener %s:%d; other names go to %s:%d", host, port, *self.forward)

    async def close(self) -> None:
        for t in self._udp:
            t.close()
        await httpio.stop_servers(self._tcp)
        for t in list(self._tasks):
            t.cancel()

    def datagram(self, transport, data: bytes, addr) -> None:
        async def work() -> None:
            reply = await self.handle(data, tcp=False)
            if reply is not None and not transport.is_closing():
                transport.sendto(reply, addr)
        task = asyncio.get_running_loop().create_task(work())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _client(self, reader, writer) -> None:
        try:
            while True:
                size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 30))[0]
                reply = await self.handle(await asyncio.wait_for(reader.readexactly(size), 10), tcp=True)
                if reply is None:
                    break
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception:
            log.exception("DNS connection failed")
        finally:
            writer.close()

    async def handle(self, wire: bytes, tcp: bool) -> bytes | None:
        try:
            query = dns.message.from_wire(wire)
        except Exception:  # noqa: BLE001 - dnspython raises many types; the resolver may still know better
            query = None
        if query is not None:
            if query.flags & dns.flags.QR:
                return None  # a reply, not a question
            server = _directed_to(query)
            if server is not None:
                try:
                    reply = await self.zones.directed(query, server)
                except (OSError, TimeoutError, UpstreamError, dns.exception.DNSException) as e:
                    log.info("DNS question for %s:%d failed: %s", *server, e)
                    return _servfail(query, echo=server)
                return _fit(reply, 65535 if tcp else max(512, query.payload if query.edns >= 0 else 512))
            try:
                reply = await self.zones.answer(query) or await self.zones.ordinary(query, self._relay)
                if reply is not None:
                    return _fit(reply, 65535 if tcp else max(512, query.payload if query.edns >= 0 else 512))
            except (OSError, TimeoutError, asyncio.IncompleteReadError) as e:
                return self._no_answer(query, e)  # asking again would outlast the client's patience
            except Exception:
                log.exception("DNS question failed; asking the ordinary resolver")
        try:
            return await self._relay(wire, tcp)
        except (OSError, TimeoutError, asyncio.IncompleteReadError) as e:
            return self._no_answer(query, e)

    def _no_answer(self, query: dns.message.Message | None, why: Exception) -> bytes | None:
        asked = " ".join(f"{q.name.to_text(True)} {dns.rdatatype.to_text(q.rdtype)}" for q in query.question) if query else "?"
        log.info("the resolver %s:%d did not answer %s: %s", *self.forward, asked, type(why).__name__)
        if query is None:
            return None
        reply = dns.message.make_response(query, recursion_available=True)
        reply.set_rcode(dns.rcode.SERVFAIL)
        return reply.to_wire()

    async def _relay(self, wire: bytes, tcp: bool) -> bytes:
        host, port = self.forward
        if tcp:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), FORWARD_TIMEOUT)
            self.zones.pool.connections.opened_out += 1
            try:
                return await _tcp_exchange(reader, writer, wire, FORWARD_TIMEOUT)
            finally:
                writer.close()
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setblocking(False)
            await loop.sock_connect(s, (host, port))
            async with asyncio.timeout(FORWARD_TIMEOUT):
                while True:
                    await loop.sock_sendall(s, wire)  # again every 2 s: a packet can get lost
                    with contextlib.suppress(TimeoutError):
                        async with asyncio.timeout(RESEND):
                            while True:
                                data = await loop.sock_recv(s, 65535)
                                if data[:2] == wire[:2]:
                                    return data


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, server: DnsServer):
        self.server = server

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.server.datagram(self.transport, data, addr)


def _blocklist_refusal(reply: dns.message.Message) -> bool:
    """An A answer of 127.0.0.1 or in 127.255.255.0/24: how DNS blocklists say "refused" (a query through
    a resolver they block, or over its free volume), never a listing (RFC 5782: 127.0.0.1 is never
    listed). Such a refusal belongs to that moment and that resolver: kept, it stood in for real answers
    (URIBL's refusal of its own test entry, Dec 22, made mailchecker drop URIBL from a later run)."""
    for rrset in reply.answer:
        if rrset.rdtype == dns.rdatatype.A:
            for r in rrset:
                a = r.to_text()
                if a == "127.0.0.1" or a.startswith("127.255.255."):
                    return True
    return False


def _directed_to(query: dns.message.Message) -> tuple[str, int] | None:
    """The server a question is meant for (the DIRECT_OPTION), or None for an ordinary question."""
    if query.edns < 0 or len(query.question) != 1:
        return None
    for o in query.options:
        if o.otype == DIRECT_OPTION:
            data = getattr(o, "data", b"")
            if len(data) == 6:
                return socket.inet_ntoa(data[2:]), struct.unpack("!H", data[:2])[0]
    return None


def _echo(server: tuple[str, int]) -> dns.edns.GenericOption:
    return dns.edns.GenericOption(DIRECT_OPTION, struct.pack("!H", server[1]) + socket.inet_aton(server[0]))


def _as_reply_to(query: dns.message.Message, body: bytes, server: tuple[str, int]) -> dns.message.Message:
    """The server's reply (stored or fresh) as the answer to this client's question: its ID, the option echoed."""
    reply = dns.message.from_wire(body, raise_on_truncation=False)
    reply.id = query.id
    reply.use_edns(0, reply.ednsflags, max(512, query.payload if query.edns >= 0 else 512), options=[_echo(server)])
    return reply


def _servfail(query: dns.message.Message, echo: tuple[str, int] | None = None) -> bytes:
    reply = dns.message.make_response(query, recursion_available=True)
    reply.set_rcode(dns.rcode.SERVFAIL)
    if echo is not None:
        reply.use_edns(0, 0, max(512, query.payload if query.edns >= 0 else 512), options=[_echo(echo)])
    return reply.to_wire()


def _fit(reply: dns.message.Message, size: int) -> bytes:
    try:
        return reply.to_wire(max_size=size)
    except dns.exception.TooBig:  # the client asks again over TCP
        reply.answer, reply.authority, reply.additional = [], [], []
        reply.flags |= dns.flags.TC
        return reply.to_wire(max_size=size)
