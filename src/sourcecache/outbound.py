"""Outbound requests, balanced across the configured interfaces.

Every upstream request leaves through one of the interfaces in
``outbound.interfaces``. For each upstream host the pool tracks, per
interface, the requests in flight, when the last one started and whether the
host has asked that interface to back off (HTTP 429 or a WHOIS rate-limit
reply). A new request goes to the interface with the fewest requests in flight
for that host (scaled by weight), then the one that has waited longest, so
traffic is spread evenly across all interfaces while each interface keeps to
the source's politeness limits on its own.

A 429 rests that interface for that host (for Retry-After, or
``default_cooldown``) and the request is retried at once on another
interface, at most once per interface. Connection failures also move the
request to another interface. Read timeouts and 5xx answers mean the source
itself is struggling and are returned as they are.
"""

from __future__ import annotations

import asyncio
from collections import Counter
import errno
import fnmatch
import hashlib
import fcntl
import logging
import os
import resource
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import learn, retry as retry_time
from .config import WEB as WEB_SOURCE, Config, Interface, Limits
from .connections import Connections

log = logging.getLogger(__name__)

LONG_REST = 600.0   # a source resting this long on every interface is worth a warning (seconds)

HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade",
})
# Not forwarded upstream: httpx sets these itself.
DROP_REQUEST = HOP_BY_HOP | {"host", "content-length", "accept-encoding"}
# Not relayed to the tool or stored: the body is decoded, re-framed and re-dated by sourcecache.
DROP_RESPONSE = HOP_BY_HOP | {"content-encoding", "content-length", "set-cookie", "date", "age", "alt-svc"}

BURST_TRIES = 5  # refusals that say "again in 0 seconds" before giving up
BUSY_PAUSE = 2.0  # seconds before a source that was busy for a moment (retry_status) is asked once more
BURST_PAUSE = 0.7  # seconds, then twice as long each time: 0.7 + 1.4 + 2.8
CONNECT_FAILURE_COOLDOWN = 15.0
UNREACHABLE_TRIES = 4  # interfaces without a connection before a host counts as down (one rescue took three)
UNREACHABLE_BUDGET = 30.0  # seconds of failed connections per request; tools give up after about 20
PLACE_FOR = 86400.0  # seconds: how long a registrar host's place (shared limit or not) is kept
PLACE_TIMEOUT = 3.0
UNREACHABLE_PAUSE = 60.0  # then, for this long, each request tries one interface only
MAX_RETRY_AFTER = 3600.0
LONG_STATED_WAIT = 3600.0  # a wait this long is a quota's reset time, not a guess: not doubled
SIOCGIFADDR = 0x8915


class UpstreamError(Exception):
    """The upstream could not be reached or did not answer in time."""

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


class AllInterfacesResting(Exception):
    def __init__(self, retry_after: float):
        super().__init__(f"every interface is resting for this host; retry in {retry_after:.0f}s")
        self.retry_after = retry_after


@dataclass
class UpstreamResponse:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    interface: str
    host: str

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def header_map(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers}


@dataclass
class _HostIfaceState:
    inflight: int = 0
    last_start: float = float("-inf")  # monotonic; never used for this host: first in line
    rest_until: float = 0.0  # monotonic
    sent: int = 0
    rate_limited: int = 0


_FRESH = _HostIfaceState()  # what an interface never used for a host looks like (never written to)


@dataclass
class OutIface:
    name: str
    address: str | None
    bind_device: bool
    weight: int
    public_ip: str | None
    client: httpx.AsyncClient | None = None
    requests: int = 0
    errors: int = 0
    rate_limited: int = 0
    observed_public_ip: str | None = None
    follow: bool = False  # the address is looked up by name (DHCP): re-read it, it can change or vanish

    @property
    def up(self) -> bool:
        return not self.follow or self.address is not None

    def socket_options(self) -> list[tuple[int, int, bytes]]:
        if self.bind_device and hasattr(socket, "SO_BINDTODEVICE"):
            return [(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.name.encode())]
        return []


UNCHECKED = "not checked: "  # prefix of problems that mean "could not ask", not "misconfigured"
PUBLIC_IP_TRIES = 3
ADDRESS_WAIT = 15.0  # no interface has an address (DHCP renumbering them all): wait this long for one


def interface_exists(name: str) -> bool:
    try:
        socket.if_nametoindex(name)
        return True
    except OSError:
        return False


class OutOfFiles(Exception):
    """No file could be opened to ask with: says nothing about what was asked."""


def raise_file_limit(want: int = 65536) -> tuple[int, int]:
    """Raise this process's own limit of open files (connections included) as far as the system
    already allows it, up to `want`. The usual starting value, 1,024, is too low for two
    large runs at once. Returns (before, now)."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    goal = want if hard == resource.RLIM_INFINITY else min(want, hard)
    if soft == resource.RLIM_INFINITY or soft >= goal:
        return soft, soft
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (goal, hard))
    except (OSError, ValueError) as e:
        log.warning("the limit of %d open files could not be raised: %s", soft, e)
        return soft, soft
    return soft, goal


def open_files() -> dict:
    """Open files and connections of this process now, and the limit."""
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    try:
        return {"now": len(os.listdir("/proc/self/fd")) - 1, "limit": limit}
    except OSError:  # none left to look with, or not Linux
        return {"now": None, "limit": limit}


def interface_ipv4(name: str) -> str | None:
    """The IPv4 address of a network interface (Linux), or None. OutOfFiles when it cannot be asked."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            packed = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack("256s", name.encode()[:15]))
        return socket.inet_ntoa(packed[20:24])
    except OSError as e:
        if e.errno in (errno.EMFILE, errno.ENFILE):
            raise OutOfFiles(str(e)) from e
        return None


def retry_after_seconds(value: str | None, default: float) -> float:
    if not value:
        return default
    value = value.strip()
    if value.isdigit():
        return min(float(value), MAX_RETRY_AFTER)
    try:
        return min(max(0.0, parsedate_to_datetime(value).timestamp() - time.time()), MAX_RETRY_AFTER)
    except (TypeError, ValueError, IndexError, OverflowError):
        return default


class OutboundPool:
    def __init__(self, config: Config):
        self.config = config
        self.ifaces: list[OutIface] = []
        self._state: dict[tuple[str, str], _HostIfaceState] = {}
        self._by_host: dict[str, list[_HostIfaceState]] = {}  # the same states, per host (no scan of all)
        self._cond: dict[str, asyncio.Condition] = {}
        self._line: dict[str, asyncio.Lock] = {}  # per host: the requests waiting for a turn, in order (acquire)
        self._tls = ssl.create_default_context()
        # per upstream host: how often moving to another interface helped
        #   rescued: refused (429, quota, 403, connect failure) on one interface, answered on another
        #   refused_everywhere: refused on every interface that was tried; the refusal went back
        #   rescued_later: answered while other interfaces rested after earlier refusals from the host
        #   all_resting: every interface was already resting for the host; not sent at all
        self.rotation: dict[str, Counter] = {}
        self.keyed: set[str] = set()  # the lanes of requests with a key: "host (key id)", see request
        # every refusal goes to the cache database (rate_limit_event, availability) through this
        self.sink = None  # async callable(event dict); set by the app
        self.host_streak: dict[str, int] = {}  # host-wide rests in a row, per host (restored from the database)
        self.host_rest_until: dict[str, float] = {}  # monotonic: end of each host's current host-wide rest
        self.unreachable_until: dict[str, float] = {}  # monotonic: a host no interface could connect to
        self.answered_sink = None  # async callable(host): the host answered, its run of rests is over
        self._sink_tasks: set[asyncio.Task] = set()
        self._host_last: dict[str, float] = {}  # monotonic: when each host (or shared limit) was last asked, from any interface
        self.shared = {h: g for g in config.shared_limits for h in g.hosts}  # host -> the limit it shares with others
        self._queued: Counter = Counter()  # per shared limit: requests waiting for their turn
        self._placed: dict[str, float] = {}  # hosts looked up for a shared limit's servers -> when to look again
        self._used: dict[tuple[str, str], float] = {}  # (host, ip) -> last used, not yet in the database
        self._outcomes: Counter = Counter()  # (host, ip, slot, what) -> n, not yet in the database
        self.connections = Connections()
        self.web_hosts: set[str] = set()  # sites asked on the web port: not learned about (note)
        self._retired: list[tuple[httpx.AsyncClient, float]] = []  # clients bound to addresses since changed
        self.check_ips = False  # set by start(): ask an echo service for each interface's public address

    # -- start-up ----------------------------------------------------------------------
    def _resolve(self, iface: Interface) -> OutIface:
        address = iface.address
        follow = address is None
        if follow:
            address = interface_ipv4(iface.name)
            if address is None:
                if not interface_exists(iface.name):
                    raise ValueError(f"interface {iface.name}: no such interface; check its name, or set 'address'")
                log.warning("interface %s has no IPv4 address yet; not used until it has one", iface.name)
        return OutIface(iface.name, address, iface.bind_device, iface.weight, iface.public_ip, follow=follow)

    def refresh_addresses(self) -> None:
        """Re-read the addresses of interfaces given by name: DHCP can change them at any time, and
        nothing can be sent from an address the interface no longer has."""
        for i in self.ifaces:
            if not i.follow:
                continue
            try:
                address = interface_ipv4(i.name)
            except OutOfFiles:
                return  # not a lost address: keep the ones known
            if address == i.address:
                continue
            old, i.address = i.address, address
            if address is None:
                log.warning("interface %s lost its address %s; not used until it has one", i.name, old)
                continue
            if i.client is not None:
                self._retired.append((i.client, time.monotonic()))  # requests under way may still finish
            i.client = self._client(i)
            log.info("interface %s: address %s -> %s", i.name, old or "none", address, extra={"event": "address"})

    async def _close_retired(self, older_than: float) -> None:
        limit = time.monotonic() - older_than
        done = [c for c, since in self._retired if since <= limit]
        self._retired = [(c, since) for c, since in self._retired if since > limit]
        for c in done:
            await c.aclose()

    def _client(self, iface: OutIface) -> httpx.AsyncClient:
        c = self.config
        transport = httpx.AsyncHTTPTransport(
            verify=self._tls, trust_env=False, local_address=iface.address,
            socket_options=iface.socket_options() or None, retries=0,
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=50, keepalive_expiry=30),
        )
        self.connections.watch(transport)
        return httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False,
                                 timeout=httpx.Timeout(c.read_timeout, connect=c.connect_timeout))

    async def start(self, check_public_ips: bool = True) -> None:
        if self.config.interfaces:
            self.ifaces = [self._resolve(i) for i in self.config.interfaces]
        else:
            self.ifaces = [OutIface("default", None, False, 1, None)]
        if self.ifaces and not any(i.up for i in self.ifaces):  # the machine has just started: DHCP is not done
            for _ in range(int(ADDRESS_WAIT)):
                await asyncio.sleep(1)
                self.refresh_addresses()
                if all(i.up for i in self.ifaces):
                    break
        for i in self.ifaces:
            if i.up and i.client is None:
                i.client = self._client(i)
        log.info("outbound interfaces: %s", ", ".join(
            f"{i.name}={i.address or ('no address' if i.follow else 'default route')}" for i in self.ifaces))
        self.check_ips = bool(check_public_ips and self.config.interfaces and self.config.public_ip_check_url)
        if self.check_ips:
            problems = await self.check_public_ips()
            unknown = [p for p in problems if p.startswith(UNCHECKED)]
            real = [p for p in problems if not p.startswith(UNCHECKED)]
            for p in unknown:  # the echo service did not answer: not a reason to stay down
                log.warning("public IP check: %s; starting anyway", p)
            if real and self.config.public_ip_check_enforce:
                raise RuntimeError("public IP check failed: " + "; ".join(real))
            problems = real
            for p in problems:
                log.warning("public IP check: %s", p)

    async def learn_public_ips(self) -> None:
        """Ask for the public addresses still unknown: interfaces without an address at start-up, or an echo
        service that did not answer then. Refusals and rotation are kept per public address."""
        if not self.check_ips:
            return
        self.refresh_addresses()
        missing = [i for i in self.ifaces if i.up and i.client is not None and i.observed_public_ip is None]
        if not missing:
            return
        for p in await self.check_public_ips(missing):
            log.warning("public IP check: %s", p)
        n = sum(i.observed_public_ip is not None for i in missing)
        if n:
            log.info("public addresses learned for %d interface(s)", n)

    async def check_public_ips(self, only: list[OutIface] | None = None) -> list[str]:
        """Ask an echo service which public address each interface (or each of ``only``) appears as."""
        url = self.config.public_ip_check_url
        problems: list[str] = []

        async def one(i: OutIface) -> None:
            why = ""
            if not i.up:
                problems.append(f"{UNCHECKED}{i.name}: no IPv4 address")
                return
            for attempt in range(PUBLIC_IP_TRIES):  # an echo service hiccup must not keep sourcecache down
                if attempt:
                    await asyncio.sleep(2 * attempt)
                try:
                    r = await i.client.get(url, timeout=self.config.connect_timeout + 10)
                    if r.status_code == 200 and r.text.strip():
                        i.observed_public_ip = r.text.strip()
                        return
                    why = f"{url} answered {r.status_code}"
                except httpx.HTTPError as e:
                    why = f"{type(e).__name__} reaching {url}"
            i.observed_public_ip = None
            problems.append(f"{UNCHECKED}{i.name}: {why} ({PUBLIC_IP_TRIES} tries)")

        await asyncio.gather(*(one(i) for i in (self.ifaces if only is None else only)))
        seen: dict[str, str] = {}
        for i in self.ifaces:
            ip = i.observed_public_ip
            if ip is None:
                continue
            if i.public_ip and ip != i.public_ip:
                problems.append(f"{i.name}: appears as {ip}, configured public_ip is {i.public_ip}")
            if ip in seen:
                problems.append(f"{i.name} and {seen[ip]} both appear as {ip}: they would not spread load")
            seen.setdefault(ip, i.name)
        return problems

    async def close(self) -> None:
        await self._close_retired(0.0)
        for i in self.ifaces:
            if i.client is not None:
                await i.client.aclose()

    # -- scheduling --------------------------------------------------------------------
    def forget_idle_sites(self, idle: float = 1800.0) -> int:
        """Drop what is kept about hosts unused for ``idle`` seconds and not resting (their per-interface
        states and lock: nothing in them matters after that long), so thousands of web-port sites and
        directly asked nameservers a day, and those reloaded at start-up, do not stay in memory for good.
        The rotation counts of sources are kept (they are reported)."""
        now = time.monotonic()
        dropped = 0
        for host in list(self._by_host):
            states = self._by_host[host]
            if any(st.inflight or st.rest_until > now or st.last_start > now - idle for st in states):
                continue
            cond = self._cond.get(host)
            if cond is not None and getattr(cond, "_waiters", None):
                continue
            line = self._line.get(host)
            if line is not None and line.locked():
                continue
            self._line.pop(host, None)
            for iface in self.ifaces:
                self._state.pop((host, iface.name), None)
            del self._by_host[host]
            self._cond.pop(host, None)
            self._host_last.pop(host, None)
            if host in self.web_hosts:
                self.rotation.pop(host, None)
            if self.unreachable_until.get(host, 0.0) <= now:
                self.unreachable_until.pop(host, None)
            dropped += 1
        return dropped

    def _peek(self, host: str, iface: OutIface) -> _HostIfaceState:
        """The state for reading only: the stored one, or a fresh one that is not stored."""
        return self._state.get((host, iface.name)) or _FRESH

    def _st(self, host: str, iface: OutIface) -> _HostIfaceState:
        key = (host, iface.name)
        st = self._state.get(key)
        if st is None:
            st = self._state[key] = _HostIfaceState()
            self._by_host.setdefault(host, []).append(st)
        return st

    def _condition(self, host: str) -> asyncio.Condition:
        c = self._cond.get(host)
        if c is None:
            c = self._cond[host] = asyncio.Condition()
        return c

    def _home(self, lane: str) -> list[OutIface]:
        """The interfaces for one key's requests: always the same first one; the others only stand in when
        it has no address or cannot connect."""
        n = len(self.ifaces)
        at = int(hashlib.sha256(lane.encode()).hexdigest(), 16) % n if n else 0
        return self.ifaces[at:] + self.ifaces[:at]

    def _members(self, group) -> list[str]:
        return [h for h, g in self.shared.items() if g is group]

    async def _place(self, host: str) -> None:
        """A registrar's RDAP or WHOIS host never asked before: where its name leads says whether it belongs to a
        shared limit (GoDaddy's other brands are aliases of its own servers). It joins the group's rest as well."""
        if host in self.shared or not host.startswith(("rdap.", "whois.")) or " " in host:
            return
        groups = [g for g in self.config.shared_limits if g.servers]
        if not groups or self._placed.get(host, 0.0) > time.monotonic():
            return
        self._placed[host] = time.monotonic() + PLACE_FOR
        try:
            names = await asyncio.wait_for(canonical_names(host), PLACE_TIMEOUT)
        except (OSError, TimeoutError, UnicodeError):
            self._placed[host] = time.monotonic() + 60
            return
        for g in groups:
            if any(fnmatch.fnmatch(n.rstrip(".").lower(), p) for n in names for p in g.servers):
                left = max((self.host_rest_until.get(h, 0.0) for h in self._members(g)), default=0.0) - time.monotonic()
                self.shared[host] = g
                log.info("%s leads to %s: it shares the limit \"%s\"", host, names[-1], g.name)
                if left > 0:
                    self.back_off_host(host, None, f"it shares the limit \"{g.name}\", which rests", first=left, exact=True)
                return

    async def acquire(self, host: str, limits: Limits, tried: set[str], keyed: bool = False) -> OutIface:
        """Wait for an interface that may send to ``host`` now, and claim a slot on it.
        ``keyed``: ``host`` is a key's lane (request); its quota is the key's, so it is not spread.

        Requests for one host wait in line and only the first looks for a slot. When all of them looked, every
        slot woke them all and each compared all interfaces: with some thousands waiting for a slow source that
        took a whole processor core, and nothing else was answered. A request that has already tried some
        interfaces waits outside the line: what it waits for may be free for those behind it."""
        line = self._line.get(host)
        if line is None:
            line = self._line[host] = asyncio.Lock()
        await self._place(host)
        group = self.shared.get(host)
        if group is not None:
            wait = self._queued[group.name] * group.interval
            if wait > group.max_wait:
                raise AllInterfacesResting(wait)
            self._queued[group.name] += 1
            try:
                async with line:
                    return await self._acquire(host, limits, tried, keyed)
            finally:
                self._queued[group.name] -= 1
        if tried:
            return await self._acquire(host, limits, tried, keyed)
        async with line:
            return await self._acquire(host, limits, tried, keyed)

    async def _acquire(self, host: str, limits: Limits, tried: set[str], keyed: bool) -> OutIface:
        cond = self._condition(host)
        group = self.shared.get(host)
        pace, every = (group.name, group.interval) if group else (host, limits.total_interval)
        give_up = time.monotonic() + ADDRESS_WAIT
        while True:
            self.refresh_addresses()
            if self._retired:
                await self._close_retired(2 * self.config.read_timeout)
            now = time.monotonic()
            if not any(i.up for i in self.ifaces):
                if now >= give_up:
                    raise UpstreamError(f"{host}: no outbound interface has an address")
                await asyncio.sleep(0.25)
                continue
            cands = [i for i in self.ifaces if i.up and i.name not in tried]
            if group is not None and group.interface:  # one address for this service, never another in its place
                cands = [i for i in cands if i.name == group.interface]
            if not cands:
                raise AllInterfacesResting(0.0)
            if keyed:
                cands = [i for i in self._home(host) if i in cands][:1]
            # _peek: an interface never used for this host has a fresh state, but none is stored for it
            # (tens of thousands of sites times every interface would fill memory)
            awake = [i for i in cands if self._peek(host, i).rest_until <= now]
            if not awake:
                raise AllInterfacesResting(min(self._peek(host, i).rest_until for i in cands) - now)
            free = [i for i in awake if self._peek(host, i).inflight < limits.concurrency]
            if free:
                def rank(i: OutIface) -> tuple:
                    st = self._peek(host, i)
                    wait = max(0.0, st.last_start + limits.interval - now)
                    # Last: overall use, so a host's first requests (all interfaces equal for it)
                    # go to the least-used interfaces instead of always the first one listed.
                    return (st.inflight / i.weight, wait, st.last_start, i.requests / i.weight)

                best = min(free, key=rank)
                st = self._st(host, best)
                wait = max(st.last_start + limits.interval,
                           self._host_last.get(pace, float("-inf")) + every) - now
                if wait <= 0:
                    self._host_last[pace] = now
                    st.inflight += 1
                    st.last_start = now
                    st.sent += 1
                    best.requests += 1
                    self._used[(host, self.public_ip(best) or f"interface:{best.name}")] = time.time()
                    return best
                await asyncio.sleep(wait)
                continue
            async with cond:
                try:
                    await asyncio.wait_for(cond.wait(), timeout=1.0)
                except TimeoutError:
                    pass

    async def release(self, host: str, iface: OutIface) -> None:
        st = self._st(host, iface)
        st.inflight = max(0, st.inflight - 1)
        cond = self._condition(host)
        async with cond:
            cond.notify_all()

    def rest(self, host: str, iface: OutIface, seconds: float) -> None:
        st = self._st(host, iface)
        st.rest_until = max(st.rest_until, time.monotonic() + seconds)

    # -- HTTP --------------------------------------------------------------------------
    def _target(self, url: str) -> str:
        """Apply upstream_override (testing only)."""
        if not self.config.upstream_override:
            return url
        parts = urlsplit(url)
        base = self.config.upstream_override.get((parts.hostname or "").lower())
        if not base:
            return url
        b = urlsplit(base)
        return urlunsplit((b.scheme, b.netloc, parts.path, parts.query, ""))

    async def _send(self, iface: OutIface, method: str, url: str, headers: list[tuple[str, str]],
                    body: bytes | None, host: str, stall: float | None = None, max_body: int | None = None,
                    timeout: tuple[float, float] | None = None) -> UpstreamResponse:
        fwd = [(k, v) for k, v in headers if k.lower() not in DROP_REQUEST]
        if stall:
            t = {"timeout": httpx.Timeout(stall, connect=self.config.connect_timeout)}
        elif timeout:
            t = {"timeout": httpx.Timeout(timeout[1], connect=timeout[0])}
        else:
            t = {}
        limit = max_body or self.config.max_body
        req = iface.client.build_request(method, self._target(url), headers=fwd, content=body or None, **t)
        resp = await iface.client.send(req, stream=True)
        try:
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > limit:
                    raise UpstreamError(f"answer from {host} is larger than {limit} bytes", 502)
                chunks.append(chunk)
        finally:
            await resp.aclose()
        out_headers = [(k, v) for k, v in resp.headers.multi_items() if k.lower() not in DROP_RESPONSE]
        return UpstreamResponse(resp.status_code, resp.reason_phrase or "", out_headers, b"".join(chunks),
                                iface.name, host)

    async def request(self, method: str, url: str, headers: list[tuple[str, str]], body: bytes | None,
                      limits: Limits, rate_limited=None, source: str | None = None,
                      not_found: tuple[int, ...] = (), stall: float | None = None, max_body: int | None = None,
                      connect_tries: int | None = None,
                      timeout: tuple[float, float] | None = None,
                      max_tries: int | None = None, host_backoff: float | None = None,
                      retry_status: tuple[int, ...] = (), key_id: str | None = None) -> UpstreamResponse:
        """Send through the least-busy interface. A 429, or an answer ``rate_limited(resp)`` flags
        (it returns the cooldown in seconds, or None), rests that interface for this host and
        the request moves to the next one; only when all are resting is the last such answer returned.
        ``not_found``: the statuses that are the source's way to say "no such thing" (an answer).
        ``stall``: after this long without an answer the request is sent again from another interface, twice
        at most; the last one may take the full read timeout. Everyone waiting for the same question would
        otherwise hang on one stuck connection.
        ``max_body``, ``connect_tries``, ``timeout`` (connect, answer): the web port's own limits; the
        defaults are cache.max_body, four interfaces before a host counts as down, and the outbound timeouts.
        ``host_backoff``: the source's own first host-wide rest, when it states no waiting time.
        ``retry_status``: statuses the source gives when it is busy for a moment: asked once more after a pause.
        ``key_id``: the request carries this key. Its quota is the key's, not an address's: it goes out from one
        address, a refusal is not tried again from another, and pace, rests and counts are kept for the key,
        apart from requests to the same host without one (or with another)."""
        host = (urlsplit(url).hostname or "").lower()
        if key_id:
            host = f"{host} (key {key_id})"  # everything below is tracked under this name
            self.keyed.add(host)
        down_after = connect_tries or UNREACHABLE_TRIES
        if source == WEB_SOURCE and len(self.web_hosts) < 500_000:
            self.web_hosts.add(host)
        tried: set[str] = set()
        last_429: UpstreamResponse | None = None
        last_error: Exception | None = None
        stalls = bursts = unreachable = busy = 0
        began = time.monotonic()
        stated_waits: list[float | None] = []  # per refusal: the retry time the source stated, if it did
        rot = self.rotation.setdefault(host, Counter())
        now_m = time.monotonic()
        resting_before = any(st.rest_until > now_m for st in self._by_host.get(host, ()))
        while True:
            refused_so_far = last_429 is not None or last_error is not None
            give_up = refused_so_far and (len(tried) >= ((max_tries if not key_id else None) or self.config.max_tries)
                                          or (key_id and last_429 is not None)
                                          or bursts >= BURST_TRIES)
            if not give_up:
                try:
                    iface = await self.acquire(host, limits, tried, keyed=bool(key_id))
                except AllInterfacesResting as e:
                    if stalls and not refused_so_far:
                        raise UpstreamError(f"{host}: no answer in time", 504) from e
                    if not refused_so_far:
                        rot["all_resting"] += 1
                        return _resting_answer(host, e.retry_after)
                    give_up = True
            if give_up:
                rot["refused_everywhere"] += 1
                if not key_id:
                    log.info("%s: refused on every interface tried (%d: %s)", host, len(tried), ", ".join(sorted(tried)))
                if last_429 is not None:  # real refusals, not only connection failures: the host rests everywhere
                    first = host_backoff if None in stated_waits else max(stated_waits, default=host_backoff)
                    self.back_off_host(host, source, first=first, exact=bool(key_id) and None not in stated_waits,
                                       why="the key was refused" if key_id else "refused on every interface tried")
                    return last_429
                raise UpstreamError(f"{host}: {type(last_error).__name__} on every interface") from last_error
            tried.add(iface.name)
            address = iface.address
            try:
                resp = await self._send(iface, method, url, headers, body, host, stall if stalls < 2 else None,
                                        max_body=max_body, timeout=timeout)
            except (httpx.ConnectError, httpx.ConnectTimeout) as e:
                if _no_such_name(e):  # the same from every interface: ask none of the others, count against none
                    raise UpstreamError(f"{host}: no such host", 502) from e
                self.refresh_addresses()
                if iface.address != address:  # our address changed under the request: not the host's doing
                    tried.discard(iface.name)
                    continue
                iface.errors += 1
                last_error = e
                self.refused(host, iface, CONNECT_FAILURE_COOLDOWN, kind="connect_error", retry_from="default",
                             detail=f"{type(e).__name__}: {e}", source=source)
                rot["refusals"] += 1
                unreachable += 1
                down = time.monotonic() < self.unreachable_until.get(host, 0.0)
                if (unreachable >= (1 if down else down_after)
                        or time.monotonic() - began > UNREACHABLE_BUDGET) and last_429 is None:
                    self.unreachable_until[host] = time.monotonic() + UNREACHABLE_PAUSE
                    log.info("%s via %s: %s; no connection from %d interface(s): the host seems down",
                             host, iface.name, type(e).__name__, unreachable)
                    rot["unreachable"] += 1
                    raise UpstreamError(f"{host}: no connection from {unreachable} interface(s) "
                                        f"({type(e).__name__})") from e
                log.info("%s via %s: %s; trying another interface", host, iface.name, type(e).__name__)
                continue
            except httpx.TimeoutException as e:
                iface.errors += 1
                self.note(host, iface, "network")
                if stall and stalls < 2:
                    stalls += 1
                    rot["stalled"] += 1
                    log.info("%s via %s: no answer in %.0fs; trying another interface", host, iface.name, stall)
                    continue
                raise UpstreamError(f"{host}: no answer in time ({type(e).__name__})", 504) from e
            except httpx.HTTPError as e:
                iface.errors += 1
                self.note(host, iface, "network")
                raise UpstreamError(f"{host}: {type(e).__name__}: {e}") from e
            except httpx.InvalidURL as e:  # an address httpx will not send: the client's, not the host's doing
                raise UpstreamError(f"{host}: not a valid URL ({e})", 400) from e
            except ssl.SSLError as e:  # e.g. a site that demands a client certificate
                iface.errors += 1
                self.note(host, iface, "network")
                raise UpstreamError(f"{host}: TLS failed ({getattr(e, 'reason', None) or e})") from e
            finally:
                await self.release(host, iface)
            if _is_browser_check(resp):  # it refuses programs, not this address: no use asking from another
                self.note(host, iface, "challenge")
                rot["refused_everywhere"] += 1
                self.back_off_host(host, source, "a browser check: the site turns programs away")
                return resp
            verdict = rate_limited(resp) if rate_limited is not None else None
            if resp.status == 429 or verdict is not None:
                cooldown, kind = verdict if isinstance(verdict, tuple) else (verdict, "rate_limited")
                if resp.status == 429 and verdict is None:
                    kind = "http_429"
                stated, where = retry_time.stated(resp.header_map(), resp.body)
                stated_waits.append(stated)
                if stated is not None:
                    wait, where = stated, where
                elif cooldown is not None:
                    wait, where = cooldown, "source setting"
                else:
                    wait, where = self.config.default_cooldown, "default"
                self.refused(host, iface, wait, kind=kind, retry_from=where, status=resp.status,
                             detail=resp.body[:200].decode("utf-8", "replace"), source=source)
                log.info("%s refused %s (%s %s) for %.0fs (%s)%s", host, iface.name,
                         kind, resp.status, wait, where, "" if key_id else "; trying another interface")
                rot["refusals"] += 1
                last_429 = resp
                if stated is not None and stated < 2:
                    # "Retry-After: 0" from one address after another: a burst limit on our whole network
                    # (registrars do this). A moment helps there, more addresses only add to the burst.
                    bursts += 1
                    if 2 <= bursts < BURST_TRIES:
                        await asyncio.sleep(BURST_PAUSE * 2 ** (bursts - 2))
                continue
            if resp.status in retry_status and not busy:
                busy = 1
                self.note(host, iface, "server_error")
                log.info("%s answered %d via %s; asking once more", host, resp.status, iface.name)
                tried.discard(iface.name)  # not this address's doing: with one interface, ask from it again
                await asyncio.sleep(BUSY_PAUSE)
                continue
            answer = _is_answer(resp, url, not_found)
            self.note(host, iface, "ok" if answer else "server_error" if resp.status >= 500
                      else "home" if 300 <= resp.status < 400 else "other")
            if answer:
                self.unreachable_until.pop(host, None)
                self.end_host_streak(host)  # it answers: the next host-wide rest starts short again
                if last_429 is not None or last_error is not None:
                    rot["rescued"] += 1
                    log.info("%s answered via %s after %d refusal(s) elsewhere", host, iface.name, len(tried) - 1)
                elif resting_before:
                    rot["rescued_later"] += 1  # other IPs were resting after earlier refusals; this one answered
            return resp

    # -- raw TCP (WHOIS) ---------------------------------------------------------------
    async def open_tcp(self, iface: OutIface, host: str, port: int, timeout: float):
        """Connect to host:port from the interface's address (and device, if configured)."""
        target_host, target_port = host, port
        override = (self.config.upstream_override.get(f"{host.lower()}:{port}")
                    or self.config.upstream_override.get(host.lower()))
        if override:
            o = urlsplit(override if "://" in override else f"tcp://{override}")
            target_host, target_port = o.hostname, o.port or port
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(target_host, target_port, type=socket.SOCK_STREAM)
        if iface.address:
            fam = socket.AF_INET6 if ":" in iface.address else socket.AF_INET
            infos = [i for i in infos if i[0] == fam] or infos
        last: Exception | None = None
        for family, stype, proto, _, addr in infos:
            sock = socket.socket(family, stype, proto)
            try:
                sock.setblocking(False)
                for level, opt, val in iface.socket_options():
                    sock.setsockopt(level, opt, val)
                if iface.address:
                    sock.bind((iface.address, 0))
                await asyncio.wait_for(loop.sock_connect(sock, addr), timeout)
                self.connections.opened_out += 1
                return await asyncio.open_connection(sock=sock)
            except (OSError, TimeoutError) as e:
                sock.close()
                last = e
        raise UpstreamError(f"{host}:{port}: cannot connect ({last})")

    async def udp(self, iface: OutIface, host: str, port: int, payload: bytes, accept, timeout: float) -> bytes:
        """Send one datagram from the interface; the first reply ``accept`` takes."""
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            for level, opt, val in iface.socket_options():
                sock.setsockopt(level, opt, val)
            if iface.address:
                sock.bind((iface.address, 0))
            await loop.sock_connect(sock, (host, port))  # only that server's datagrams are received
            await loop.sock_sendall(sock, payload)
            async with asyncio.timeout(timeout):
                while True:
                    data = await loop.sock_recv(sock, 65535)
                    if accept(data):
                        return data

    # -- refusals: kept in the cache database --------------------------------------------
    def public_ip(self, iface: OutIface) -> str | None:
        return iface.observed_public_ip or iface.public_ip

    def note(self, host: str, iface: OutIface, what: str) -> None:
        """Count how a request ended (learn.py works out limits and outages from these). Sites asked on the
        web port are left out: tens of thousands of company sites, each asked a few times, would bury the
        sources in what was learned (their refusals are still recorded)."""
        if host in self.web_hosts:
            return
        now = int(time.time())
        ip = self.public_ip(iface) or f"interface:{iface.name}"
        self._outcomes[(host, ip, now - now % learn.SLOT, what)] += 1

    def take_used(self) -> list[tuple[str, str, float]]:
        rows = [(*k, at) for k, at in self._used.items()]
        self._used.clear()
        return rows

    def take_outcomes(self) -> list[tuple[str, str, int, str, int]]:
        rows = [(*k, n) for k, n in self._outcomes.items()]
        self._outcomes.clear()
        return rows

    def refused(self, host: str, iface: OutIface, wait: float, *, kind: str, retry_from: str,
                status: int | None = None, detail: str = "", source: str | None = None) -> None:
        """A refusal from ``host`` on ``iface``: rest that interface for ``wait`` seconds and record it
        (rate_limit_event, and the host's availability from that public IP)."""
        self.note(host, iface, learn.KINDS.get(kind, "other"))
        if kind != "connect_error":
            iface.rate_limited += 1
            self._st(host, iface).rate_limited += 1
        self.rest(host, iface, wait)
        group = self.shared.get(host)
        if group is not None and kind != "connect_error":  # the limit is for all of us: nobody asks any of its hosts
            for h in self._members(group):
                self.back_off_host(h, source, "its limit counts all our addresses together", first=wait, exact=True)
        if self.sink is None:
            return
        now = time.time()
        event = dict(at=now, source=source, host=host, interface=iface.name, public_ip=self.public_ip(iface),
                     kind=kind, status=status, detail=" ".join(detail.split())[:300], retry_at=now + max(0.0, wait),
                     retry_from=retry_from)
        task = asyncio.get_running_loop().create_task(self._emit(event))
        self._sink_tasks.add(task)
        task.add_done_callback(self._sink_tasks.discard)

    async def _emit(self, event: dict) -> None:
        try:
            await self.sink(event)
        except Exception:  # noqa: BLE001 - recording must never break a request
            log.exception("could not record a refusal from %s", event.get("host"))

    async def flush_refusals(self) -> None:
        if self._sink_tasks:
            await asyncio.gather(*list(self._sink_tasks), return_exceptions=True)

    def back_off_host(self, host: str, source: str | None = None, why: str = "refused on every interface tried",
                      first: float | None = None, exact: bool = False) -> float:
        """The host refused every interface tried: rest it on ALL interfaces, 30 min doubling each time.
        ``first`` replaces the 30 min: the longest wait the source itself asked for, when it did each time
        (a registrar's "Retry-After: 60" must not cost half an hour). A stated wait of an hour or more is
        kept as it is, never doubled.
        ``exact``: rest for ``first``, not doubled: a key's quota is back when the source says so.
        Requests that were refused together count once."""
        left = self.host_rest_until.get(host, 0.0) - time.monotonic()
        if left > 0 and not (exact and first is not None and first > left + 5):  # a longer stated wait counts
            return left
        streak = self.host_streak.get(host, 0) + 1
        self.host_streak[host] = streak
        base = self.config.host_backoff if first is None else max(first, self.config.default_cooldown)
        if first is not None and (exact or first >= LONG_STATED_WAIT):
            wait = min(first, self.config.host_backoff_max)  # a daily quota's reset: later than the source said only loses the new quota
        else:
            wait = min(base * 2 ** (streak - 1), self.config.host_backoff_max)
        now_m = time.monotonic()
        self.host_rest_until[host] = now_m + wait
        for i in self.ifaces:
            st = self._st(host, i)
            st.rest_until = max(st.rest_until, now_m + wait)
        log.log(logging.WARNING if wait >= LONG_REST and host not in self.web_hosts else logging.INFO,
                "%s: %s; resting it on all %d interfaces for %.0f min (time %d in a row)",
                host, why, len(self.ifaces), wait / 60, streak)
        if self.sink is not None:
            now = time.time()
            event = dict(at=now, source=source, host=host, interface="*", public_ip=None, kind="host_backoff",
                         status=streak, detail=f"{why}; time {streak} in a row",
                         retry_at=now + wait, retry_from=f"host backoff x{streak}")
            task = asyncio.get_running_loop().create_task(self._emit(event))
            self._sink_tasks.add(task)
            task.add_done_callback(self._sink_tasks.discard)
        return wait

    def end_host_streak(self, host: str) -> None:
        """The host answered: forget its run of host-wide rests, here and for later processes."""
        group = self.shared.get(host)
        for h in self._members(group) if group is not None else (host,):
            self._end_streak(h)

    def _end_streak(self, host: str) -> None:
        if self.host_streak.pop(host, None) is None or self.answered_sink is None:
            return

        async def emit() -> None:
            try:
                await self.answered_sink(host)
            except Exception:  # noqa: BLE001 - recording must never break a request
                log.exception("could not record that %s answered", host)

        task = asyncio.get_running_loop().create_task(emit())
        self._sink_tasks.add(task)
        task.add_done_callback(self._sink_tasks.discard)

    def restore_use(self, rows: list[tuple[str, str, float]]) -> None:
        """(host, ip key, last used (unix time)): carry on each host's rotation where earlier processes
        left it. Without this every process starts with the same interface, and a source asked once
        per process is only ever asked from one public IP."""
        now_m, now_w = time.monotonic(), time.time()
        by_key = {f"interface:{i.name}": i for i in self.ifaces}
        by_key |= {self.public_ip(i): i for i in self.ifaces if self.public_ip(i)}
        for host, ip_key, used in rows:
            iface = by_key.get(ip_key)
            if iface is not None:
                st = self._st(host, iface)
                st.last_start = max(st.last_start, now_m - max(0.0, now_w - used))
                pace = self.shared[host].name if host in self.shared else host
                self._host_last[pace] = max(self._host_last.get(pace, float("-inf")), st.last_start)

    def restore_availability(self, rows: list[dict]) -> int:
        """Rest interfaces until the times the database expects hosts to accept them again."""
        now_m, now_w = time.monotonic(), time.time()
        n = 0
        for row in rows:
            if row["available_at"] <= now_w:
                continue
            if row["interface"] == "*":  # a host-wide rest: every interface
                targets = list(self.ifaces)
                self.host_rest_until[row["host"]] = now_m + row["available_at"] - now_w
            else:
                iface = next((i for i in self.ifaces if self.public_ip(i) and self.public_ip(i) == row["ip_key"]), None)
                if iface is None:  # public IP unknown here (no check): the interface it was recorded on
                    iface = next((i for i in self.ifaces if i.name == row["interface"]), None)
                targets = [iface] if iface is not None else []
            for iface in targets:
                st = self._state.setdefault((row["host"], iface.name), _HostIfaceState())
                st.rest_until = max(st.rest_until, now_m + row["available_at"] - now_w)
                n += 1
        return n

    # -- reporting ---------------------------------------------------------------------
    def stats(self) -> dict:
        now = time.monotonic()
        resting = {}
        for (host, name), st in self._state.items():
            if st.rest_until > now:
                resting.setdefault(host, {})[name] = round(st.rest_until - now, 1)
        return {
            "interfaces": [
                {"name": i.name, "address": i.address, "public_ip": i.observed_public_ip or i.public_ip,
                 "requests": i.requests, "rate_limited": i.rate_limited, "errors": i.errors}
                for i in self.ifaces
            ],
            "resting": resting,
            # requests with a key, per key (request): what was sent and refused, and how long the key still rests
            "keys": {lane: {"sent": sum(st.sent for st in self._by_host.get(lane, ())),
                            "refused": sum(st.rate_limited for st in self._by_host.get(lane, ())),
                            "resting_for": round(max(0.0, self.host_rest_until.get(lane, 0.0) - now), 1),
                            "interface": next((i.name for i in self._home(lane) if i.up), None)}
                     for lane in sorted(self.keyed)},
            "rotation": {h: dict(c) for h, c in sorted(self.rotation.items()) if c},
        }


async def canonical_names(host: str) -> list[str]:
    """The name a host's address record is finally found under (the end of its aliases)."""
    found = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
    return [x[3] for x in found if x[3]] or [host]


def _no_such_name(e: BaseException) -> bool:
    """The host's name does not exist (a failed lookup, not a refused connection)."""
    seen = set()
    while e is not None and id(e) not in seen:
        seen.add(id(e))
        if isinstance(e, socket.gaierror) and e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
            return True
        if "[Errno -2] Name or service not known" in str(e) or "[Errno -5] No address associated" in str(e):
            return True
        e = e.__cause__ or e.__context__
    return False


def _is_browser_check(resp: UpstreamResponse) -> bool:
    """A page that makes visitors prove they are a browser (Vercel, Cloudflare say so in a header)."""
    return resp.status >= 400 and "challenge" in (
        (resp.header("x-vercel-mitigated") or "").lower(), (resp.header("cf-mitigated") or "").lower())


def _is_answer(resp: UpstreamResponse, url: str, not_found: tuple[int, ...] = ()) -> bool:
    """A real answer, for the rotation counts: a 2xx, "not found" (404/410, unless it is an HTML error
    page), or a redirect somewhere other than the home page (dnshistory on hiatus sends every page
    to its home page: not an answer)."""
    if 200 <= resp.status < 300:
        return True
    if resp.status in (404, 410) or resp.status in not_found:
        return "html" not in (resp.header("content-type") or "").lower()
    if 300 <= resp.status < 400:
        from .validate import redirects_to_home_page
        p = urlsplit(url)
        return not redirects_to_home_page(resp.header("location") or "", p.hostname, p.path or "/")
    return False


def _resting_answer(host: str, retry_after: float) -> UpstreamResponse:
    secs = max(1, int(retry_after + 0.999))
    body = f"sourcecache: every outbound interface is rate-limited by {host}; retry in {secs}s\n".encode()
    # 429, not 503: tools treat a rate limit as "wait and ask again later" (domainfinder backs a registrar
    # off and retries it at the end), but a 503 as a failure, and give up on the answer
    return UpstreamResponse(429, "Too Many Requests",
                            [("Retry-After", str(secs)), ("Content-Type", "text/plain")], body, "", host)
