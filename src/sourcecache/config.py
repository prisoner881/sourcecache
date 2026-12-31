"""Configuration: a YAML file merged over the built-in defaults (data/defaults.yaml).

Durations are written as ``30d``, ``12h``, ``10m``, ``15s``, ``500ms`` or a
plain number of seconds; sizes as ``512MiB``, ``64KiB`` or a number of bytes.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .rdapbases import REGISTRAR, RdapBases

MAX_TTL_CEILING = 30 * 86400  # the cache never keeps anything longer than 30 days
MAX_KEEP = 120 * 86400.0  # longest keep_for: an expired copy is never older than this
MAX_STALE = 90 * 86400.0  # longest an expired answer may be kept to stand in for a failed lookup

_DUR = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w)?\s*$", re.I)
_DUR_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, None: 1}
_SIZE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(b|kb|kib|mb|mib|gb|gib)?\s*$", re.I)
_SIZE_UNITS = {None: 1, "b": 1, "kb": 1000, "kib": 1024, "mb": 10**6, "mib": 2**20, "gb": 10**9, "gib": 2**30}


class ConfigError(ValueError):
    pass


def duration(value: Any, what: str = "duration") -> float:
    """Seconds from ``30d`` / ``10m`` / ``15s`` / ``500ms`` / a number."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    m = _DUR.match(str(value))
    if not m:
        raise ConfigError(f"{what}: cannot read {value!r} as a duration (examples: 30d, 12h, 10m, 15s)")
    unit = m.group(2).lower() if m.group(2) else None
    return float(m.group(1)) * _DUR_UNITS[unit]


def size(value: Any, what: str = "size") -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    m = _SIZE.match(str(value))
    if not m:
        raise ConfigError(f"{what}: cannot read {value!r} as a size (examples: 512MiB, 64KiB)")
    unit = m.group(2).lower() if m.group(2) else None
    return int(float(m.group(1)) * _SIZE_UNITS[unit])


def host_port(value: str, default_host: str = "127.0.0.1") -> tuple[str, int]:
    value = str(value).strip()
    if value.startswith("["):  # [::1]:3128
        host, _, port = value[1:].partition("]:")
        return host, int(port)
    if value.count(":") == 1:
        host, port = value.split(":")
        return host or default_host, int(port)
    if value.isdigit():
        return default_host, int(value)
    raise ConfigError(f"listen address {value!r}: write it as host:port")


@dataclass
class Limits:
    """Politeness limits, applied per upstream host *and* per outbound interface."""

    concurrency: int = 4
    interval: float = 0.0  # minimum seconds between request starts
    total_interval: float = 0.0  # the same over ALL interfaces: a site's crawl delay

    @classmethod
    def parse(cls, raw: dict | None, base: "Limits | None" = None) -> "Limits":
        base = base or cls()
        raw = raw or {}
        return cls(
            concurrency=max(1, int(raw.get("concurrency", base.concurrency))),
            interval=duration(raw.get("interval", base.interval), "limits.interval"),
            total_interval=duration(raw.get("total_interval", base.total_interval), "limits.total_interval"),
        )


@dataclass
class SharedLimit:
    """Hosts that share one limit, which counts all our addresses together (GoDaddy: four host names)."""

    name: str
    hosts: tuple[str, ...]
    interval: float  # seconds between questions to any of the hosts, from whichever interface
    max_wait: float = 60.0  # a longer queue than this is answered "ask again later" (429)
    servers: tuple[str, ...] = ()  # patterns: an rdap.* or whois.* host whose name leads to such a server joins
    interface: str | None = None  # ask from this outbound interface only (its name); None: all in turn


@dataclass
class Source:
    """One cached source: which requests belong to it and how long answers live."""

    name: str
    hosts: list[str]
    paths: list[str] = field(default_factory=list)  # glob patterns on the path; empty = every path
    ttl: float = 86400.0
    negative_ttl: float = 3600.0  # for 404 / 410 / NXDOMAIN / "no match"
    validate: str = "any"  # any | json | json_array | rdap | doh | crtsh
    cache_status: tuple[int, ...] = (200, 301, 302, 303, 307, 308, 404, 410)
    negative_status: tuple[int, ...] = (404, 410)  # answers kept for negative_ttl only
    limits: Limits = field(default_factory=Limits)
    host_limits: dict[str, Limits] = field(default_factory=dict)  # per-host overrides
    reject_body: list[re.Pattern] = field(default_factory=list)  # 2xx bodies that are really errors
    rate_limit_body: list[re.Pattern] = field(default_factory=list)  # bodies that mean "quota spent for this IP"
    rate_limit_cooldown: float | None = None  # rest per interface after one; None: Retry-After or default_cooldown
    host_backoff: float | None = None  # first host-wide rest after a refusal everywhere; None: outbound.host_backoff
    retry_status: tuple[int, ...] = ()  # statuses that mean "busy for a moment": asked once more after 2 s
    rate_limit_status: tuple[int, ...] = ()  # statuses that mean "this IP is refused" (403 for scraped sites)
    rate_limit_home_redirect: bool = False  # a redirect to the site's home page means "this IP is refused"
    rate_limit_reset_utc: tuple[int, int] | None = None  # a daily quota's reset (UTC): rest until then
    cache_post: bool = False  # cache POSTs keyed on their body (read-only APIs such as DoH)
    honor_no_store: bool = False
    min_ttl: float | None = None  # floor on upstream-stated TTLs; None = cache.min_ttl
    stall: float | None = None  # no answer after this long: ask again from another interface; None = wait
    user_agent: str | None = None  # sent upstream in place of a missing or generic client User-Agent
    crtsh_database: bool = False  # crt.sh only: answer searches from its PostgreSQL database, web API as fallback
    stale_for: float | None = None  # an expired answer stands in for a failed lookup this long; None = cache.stale_for
    max_body: int | None = None  # larger answers are refused (502); None = cache.max_body
    # Paid APIs: the caller's key goes upstream but never into the cache key or the database, so one paid
    # answer serves every tool. The answer must not depend on whose key asked.
    key_params: tuple[str, ...] = ()  # query parameters that carry the key (lower case)
    key_headers: tuple[str, ...] = ()  # request headers that carry the key (lower case)
    key_json: tuple[str, ...] = ()  # top-level fields of a JSON POST body that carry the key
    max_tries: int | None = None  # interfaces one request may try after refusals; None = outbound.max_tries

    def limits_for(self, host: str) -> Limits:
        return self.host_limits.get(host, self.limits)

    def stale_limit(self, default: float) -> float:
        """How long after expiry an answer of this source may stand in for a failed lookup."""
        return default if self.stale_for is None else self.stale_for

    def matches_host(self, host: str) -> bool:
        return any(fnmatch.fnmatchcase(host, p) for p in self.hosts)

    def matches(self, host: str, path: str) -> bool:
        if not self.matches_host(host):
            return False
        return not self.paths or any(fnmatch.fnmatchcase(path, p) for p in self.paths)


@dataclass
class Interface:
    """An outbound interface (or sub-interface) that upstream requests may leave from."""

    name: str
    address: str | None = None  # source address to bind; looked up from the interface name if omitted
    public_ip: str | None = None  # expected public address, checked at start-up
    bind_device: bool = False  # also bind to the device (SO_BINDTODEVICE; needs CAP_NET_RAW)
    weight: int = 1


@dataclass
class WhoisListener:
    listen: tuple[str, int]
    server: str


@dataclass
class DnsZone:
    """A DNS zone that is a data source: asked at its own name servers, from every interface in turn."""

    name: str
    zones: list[str]
    ttl: float = 86400.0  # at most; the records' own TTL counts
    negative_ttl: float = 3600.0
    limits: Limits = field(default_factory=lambda: Limits(concurrency=4, interval=0.0))
    servers: list[tuple[str, int]] = field(default_factory=list)  # instead of the zone's NS records


@dataclass
class Config:
    proxy_listen: tuple[str, int] | None = ("127.0.0.1", 3128)
    use_log: Path | None = None  # who asked what, for tools that name themselves (uselog.py); None = off
    web_listen: tuple[str, int] | None = None  # the web port: any site's pages, for the tools that fetch them
    tls_listen: tuple[str, int] | None = None
    admin_listen: tuple[str, int] | None = ("127.0.0.1", 8099)
    admin_token: str | None = None
    admin_panels: list[Path] = field(default_factory=list)  # cards other programs add to the dashboard (dashboard.py)
    admin_events: list[Path] = field(default_factory=list)  # event logs of other programs, shown with ours (events.py)

    ca_cert: Path = Path("ca/sourcecache-ca.pem")
    ca_key: Path = Path("ca/sourcecache-ca.key")

    database: str = "sourcecache.sqlite"

    @property
    def event_file(self) -> Path | None:
        """Where sourcecache notes its own events: beside the database (none for one in memory)."""
        return None if self.database == ":memory:" else Path(self.database + ".events.jsonl")

    max_ttl: float = MAX_TTL_CEILING
    prune_interval: float = 600.0
    max_body: int = 512 * 2**20
    honor_upstream_ttl: bool = True
    min_ttl: float = 86400.0  # an upstream-stated TTL never lowers a lifetime below this
    stale_for: float = 83 * 86400.0  # expired answers are kept this long, to stand in when a lookup fails
    keep_for: float | None = 90 * 86400.0  # ...or, set: until this long after they were fetched (stale_for = keep_for - ttl)
    dns_stale_for: float = 86400.0  # ordinary names (RFC 8767 serve-stale): an expired answer beats none

    interfaces: list[Interface] = field(default_factory=list)
    public_ip_check_url: str | None = "https://checkip.amazonaws.com/"
    public_ip_check_enforce: bool = True
    connect_timeout: float = 15.0
    read_timeout: float = 120.0
    default_cooldown: float = 60.0
    max_tries: int = 10  # interfaces one request may try before its refusal goes back to the tool
    shared_limits: list[SharedLimit] = field(default_factory=list)
    host_backoff: float = 1800.0  # a host that refused every interface tried rests on all of them this long,
    host_backoff_max: float = 86400.0  # doubling each time it happens again, up to this
    default_limits: Limits = field(default_factory=Limits)

    user_agent: str | None = None  # every source's user_agent unless it sets its own
    sources: list[Source] = field(default_factory=list)
    web: Source = field(default_factory=lambda: web_source({}, Limits(concurrency=4, interval=0.0)))
    web_connect_timeout: float = 6.0  # a site that does not take the connection in this long is down
    web_timeout: float = 20.0  # for its answer
    web_connect_tries: int = 2  # interfaces tried for a site that refuses connections before it counts as down

    dns_listeners: list[tuple[str, int]] = field(default_factory=list)
    dns_forward: tuple[str, int] | None = None  # None: the system's resolver (/etc/resolv.conf)
    dns_timeout: float = 1.0
    dns_max_ttl: float = 7 * 86400.0  # ordinary names, through the listener: their records' TTL, at most this
    dns_zones: list[DnsZone] = field(default_factory=list)

    whois_listeners: list[WhoisListener] = field(default_factory=list)
    whois_ttl: float = 7 * 86400.0
    whois_negative_ttl: float = 3600.0
    whois_timeout: float = 30.0
    whois_limits: Limits = field(default_factory=lambda: Limits(concurrency=1, interval=1.0))
    whois_rate_limit_patterns: list[str] = field(default_factory=list)
    whois_no_match_patterns: list[str] = field(default_factory=list)

    # Testing only: send requests for a host to another address (host -> "http://127.0.0.1:8080").
    upstream_override: dict[str, str] = field(default_factory=dict)
    # RDAP servers learned from registries' answers and IANA's bootstrap file (rdapbases), filled at run time
    rdap_bases: RdapBases = field(default_factory=RdapBases)

    # -- lookups -----------------------------------------------------------------------
    def source_for(self, host: str, path: str) -> Source | None:
        host = host.lower()
        for s in self.sources:
            if s.matches(host, path):
                return s
        kind = self.rdap_bases.kind(host, path)  # an RDAP server named by a registry or by IANA
        if kind is not None:
            name = "rdap_registrar" if kind == REGISTRAR else "rdap_domain"
            return next((s for s in self.sources if s.name == name), None)
        return None

    def intercepts(self, host: str) -> bool:
        """Whether CONNECTs to this host are decrypted and handled by the cache."""
        host = host.lower()
        return any(s.matches_host(host) for s in self.sources) or self.rdap_bases.has_host(host)

    def is_source_request(self, host: str, path: str) -> bool:
        """Whether a request may be answered at all. On a host a source names, any path (unlisted ones
        are not cached). A host only a pattern matches (RDAP servers) might be someone's website:
        there, only the source's own paths."""
        host = host.lower().rstrip(".")
        return self.source_for(host, path) is not None or any(host in s.hosts for s in self.sources)

    def limits_for(self, source: Source | None, host: str) -> Limits:
        return source.limits_for(host) if source else self.default_limits


def _load_yaml(text: str, where: str) -> dict:
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"{where}: {e}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{where}: the top level must be a mapping")
    return data


def defaults_raw() -> dict:
    text = resources.files("sourcecache").joinpath("data/defaults.yaml").read_text(encoding="utf-8")
    return _load_yaml(text, "built-in defaults")


def _address(value: Any, what: str) -> tuple[str, int]:
    """``192.0.2.1`` or ``192.0.2.1:5353`` (DNS servers: the port is 53 unless given)."""
    host, _, port = str(value).strip().partition(":")
    if not host or (port and not port.isdigit()):
        raise ConfigError(f"{what}: expected an IPv4 address, with :port if it is not 53, got {value!r}")
    return host, int(port or 53)


def _parse_source(raw: dict, default_limits: Limits, max_ttl: float) -> Source:
    if "name" not in raw or "hosts" not in raw:
        raise ConfigError(f"source {raw!r}: needs at least 'name' and 'hosts'")
    name = str(raw["name"])
    hosts = [str(h).lower() for h in raw["hosts"]]
    validate = str(raw.get("validate", "any"))
    if validate not in ("any", "json", "json_array", "rdap", "doh", "crtsh"):  # ("web": the web port only)
        raise ConfigError(f"source {name}: unknown validate {validate!r}")
    ttl = min(duration(raw.get("ttl", "1d"), f"source {name}: ttl"), max_ttl)
    neg = min(duration(raw.get("negative_ttl", "1h"), f"source {name}: negative_ttl"), ttl)
    min_ttl = None if raw.get("min_ttl") is None else duration(raw["min_ttl"], f"source {name}: min_ttl")
    negative = tuple(int(s) for s in raw.get("negative_status", Source.negative_status))
    status = tuple(sorted(set(int(s) for s in raw.get("cache_status", Source.cache_status)) | set(negative)))
    limits = Limits.parse(raw.get("limits"), default_limits)
    host_limits = {str(h).lower(): Limits.parse(v, limits) for h, v in (raw.get("host_limits") or {}).items()}
    reject = []
    for pat in raw.get("reject_body", []) or []:
        try:
            reject.append(re.compile(str(pat)))
        except re.error as e:
            raise ConfigError(f"source {name}: reject_body {pat!r}: {e}") from None
    rl_body = []
    for pat in raw.get("rate_limit_body", []) or []:
        try:
            rl_body.append(re.compile(str(pat)))
        except re.error as e:
            raise ConfigError(f"source {name}: rate_limit_body {pat!r}: {e}") from None
    rl_cool = raw.get("rate_limit_cooldown")
    reset = raw.get("rate_limit_reset_utc")
    if reset is not None:
        m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*", str(reset))
        if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
            raise ConfigError(f"source {name}: rate_limit_reset_utc: expected HH:MM (UTC), got {reset!r}")
        reset = (int(m.group(1)), int(m.group(2)))
    return Source(
        name=name,
        hosts=hosts,
        paths=[str(p) for p in raw.get("paths", [])],
        ttl=ttl,
        negative_ttl=neg,
        validate=validate,
        cache_status=status,
        negative_status=negative,
        limits=limits,
        host_limits=host_limits,
        reject_body=reject,
        rate_limit_body=rl_body,
        retry_status=tuple(int(s) for s in raw.get("retry_status", []) or []),
        rate_limit_status=tuple(int(s) for s in raw.get("rate_limit_status", []) or []),
        rate_limit_home_redirect=bool(raw.get("rate_limit_home_redirect", False)),
        rate_limit_reset_utc=reset,
        rate_limit_cooldown=None if rl_cool is None else duration(rl_cool, f"source {name}: rate_limit_cooldown"),
        host_backoff=None if raw.get("host_backoff") is None else duration(
            raw["host_backoff"], f"source {name}: host_backoff"),
        cache_post=bool(raw.get("cache_post", False)),
        honor_no_store=bool(raw.get("honor_no_store", False)),
        min_ttl=min_ttl,
        stall=None if raw.get("stall") is None else duration(raw["stall"], f"source {name}: stall"),
        user_agent=(str(raw["user_agent"]).strip() or None) if raw.get("user_agent") else None,
        crtsh_database=bool(raw.get("crtsh_database", False)),
        stale_for=None if raw.get("stale_for") is None else min(
            duration(raw["stale_for"], f"source {name}: stale_for"), MAX_STALE),
        key_params=tuple(str(x).lower() for x in raw.get("key_params", []) or []),
        key_headers=tuple(str(x).lower() for x in raw.get("key_headers", []) or []),
        key_json=tuple(str(x) for x in raw.get("key_json", []) or []),
        max_tries=None if raw.get("max_tries") is None else max(1, int(raw["max_tries"])),
    )


def parse(raw: dict, base_dir: Path | None = None) -> Config:
    """Build a Config from a user mapping merged over the defaults.

    Keys inside a section override the defaults' keys one by one (setting
    ``whois.listeners`` keeps the default ``whois.rate_limit_patterns``).
    ``sources`` merge by name: a user source with a default's name overrides
    its keys, new names are added in front (so they match first), and
    ``enabled: false`` drops one.
    """
    base_dir = base_dir or Path.cwd()
    d = defaults_raw()
    merged = dict(d)
    for k, v in raw.items():
        if k == "sources":
            continue
        if isinstance(v, dict) and isinstance(d.get(k), dict):
            merged[k] = {**d[k], **v}  # a section's keys override the defaults' one by one
        else:
            merged[k] = v

    # sources: by name
    by_name = {s["name"]: s for s in d.get("sources", [])}
    order = [s["name"] for s in d.get("sources", [])]
    extra: list[str] = []
    for s in raw.get("sources", []) or []:
        if not isinstance(s, dict) or "name" not in s:
            raise ConfigError(f"sources: every entry needs a name ({s!r})")
        if s["name"] in by_name:
            by_name[s["name"]] = {**by_name[s["name"]], **s}
        else:
            by_name[s["name"]] = s
            extra.append(s["name"])
    source_raws = [by_name[n] for n in extra + order if by_name[n].get("enabled", True)]

    c = Config()
    listen = merged.get("listen", {}) or {}
    c.proxy_listen = host_port(listen["proxy"]) if listen.get("proxy") else None
    c.tls_listen = host_port(listen["tls"]) if listen.get("tls") else None
    c.web_listen = host_port(listen["web"]) if listen.get("web") else None
    c.use_log = Path(str(raw_use)).expanduser() if (raw_use := listen.get("use_log")) else None
    c.admin_listen = host_port(listen["admin"]) if listen.get("admin") else None
    c.admin_token = (merged.get("admin", {}) or {}).get("token") or None
    c.admin_panels = [(base_dir / Path(str(p)).expanduser()).resolve()
                      for p in (merged.get("admin", {}) or {}).get("panels") or []]
    c.admin_events = [(base_dir / Path(str(p)).expanduser()).resolve()
                      for p in (merged.get("admin", {}) or {}).get("events") or []]

    ca = merged.get("ca", {}) or {}
    c.ca_cert = (base_dir / ca.get("cert", c.ca_cert)).resolve()
    c.ca_key = (base_dir / ca.get("key", c.ca_key)).resolve()

    db = str((merged.get("database", {}) or {}).get("path", c.database))
    c.database = db if db == ":memory:" else str((base_dir / db).resolve())

    cache = merged.get("cache", {}) or {}
    c.max_ttl = duration(cache.get("max_ttl", "30d"), "cache.max_ttl")
    if c.max_ttl > MAX_TTL_CEILING:
        raise ConfigError("cache.max_ttl: at most 30d")
    c.prune_interval = duration(cache.get("prune_interval", "10m"), "cache.prune_interval")
    c.max_body = size(cache.get("max_body", "512MiB"), "cache.max_body")
    c.honor_upstream_ttl = bool(cache.get("honor_upstream_ttl", True))
    c.min_ttl = duration(cache.get("min_ttl", "1d"), "cache.min_ttl")
    if cache.get("stale_for") is not None:  # an explicit time after expiry, for every source without its own
        c.keep_for = None
        c.stale_for = duration(cache["stale_for"], "cache.stale_for")
        if c.stale_for > MAX_STALE:
            raise ConfigError("cache.stale_for: at most 90d")
    else:
        c.keep_for = duration(cache.get("keep_for", "90d"), "cache.keep_for")
        if c.keep_for > MAX_KEEP:
            raise ConfigError("cache.keep_for: at most 120d")

    out = merged.get("outbound", {}) or {}
    c.interfaces = []
    for i, iface in enumerate(out.get("interfaces", []) or []):
        if isinstance(iface, str):
            iface = {"name": iface}
        if not iface.get("name") and not iface.get("address"):
            raise ConfigError(f"outbound.interfaces[{i}]: give a name, an address, or both")
        c.interfaces.append(Interface(
            name=str(iface.get("name") or iface["address"]),
            address=iface.get("address"),
            public_ip=iface.get("public_ip"),
            bind_device=bool(iface.get("bind_device", False)),
            weight=max(1, int(iface.get("weight", 1))),
        ))
    names = [i.name for i in c.interfaces]
    if len(set(names)) != len(names):
        raise ConfigError("outbound.interfaces: names must be unique")
    check = out.get("public_ip_check", {}) or {}
    c.public_ip_check_url = check.get("url", c.public_ip_check_url) or None
    c.public_ip_check_enforce = bool(check.get("enforce", True))
    c.connect_timeout = duration(out.get("connect_timeout", "15s"), "outbound.connect_timeout")
    c.read_timeout = duration(out.get("read_timeout", "120s"), "outbound.read_timeout")
    c.default_cooldown = duration(out.get("default_cooldown", "60s"), "outbound.default_cooldown")
    c.max_tries = int(out.get("max_tries", 10))
    if c.max_tries < 1:
        raise ConfigError("outbound.max_tries: at least 1")
    c.host_backoff = duration(out.get("host_backoff", "30m"), "outbound.host_backoff")
    c.host_backoff_max = duration(out.get("host_backoff_max", "1d"), "outbound.host_backoff_max")
    c.default_limits = Limits.parse(out.get("default_limits"))
    seen: set[str] = set()
    limits = {**(d["outbound"].get("shared_limits") or {})}  # by name: a user's keys override the defaults' one by one
    for name, own in ((raw.get("outbound") or {}).get("shared_limits") or {}).items():
        limits[name] = {**(limits.get(name) or {}), **own} if own else None
    for name, raw in limits.items():
        if not raw:  # switched off in the user's file
            continue
        hosts = tuple(str(h).lower() for h in raw.get("hosts") or [])
        servers = tuple(str(h).lower() for h in raw.get("servers") or [])
        if not (hosts or servers) or seen & set(hosts):
            raise ConfigError(f"outbound.shared_limits.{name}: list its hosts or servers, each host in one group only")
        seen |= set(hosts)
        only = str(raw["interface"]) if raw.get("interface") else None
        if only and only not in names:
            raise ConfigError(f"outbound.shared_limits.{name}.interface: {only!r} is not one of outbound.interfaces")
        c.shared_limits.append(SharedLimit(
            str(name), hosts, duration(raw.get("interval", "1s"), f"outbound.shared_limits.{name}.interval"),
            duration(raw.get("max_wait", "60s"), f"outbound.shared_limits.{name}.max_wait"), servers, only))

    if str(merged.get("passthrough", "reject")) != "reject":
        raise ConfigError("passthrough: no longer available. sourcecache serves sources only and never relays "
                          "other requests (such as to target websites); remove the setting")

    c.sources = [_parse_source(s, c.default_limits, c.max_ttl) for s in source_raws]
    wr = merged.get("web", {}) or {}
    c.web = web_source(wr, Limits.parse(wr.get("limits"), Limits(concurrency=4, interval=0.0)), c.max_ttl)
    c.web_connect_timeout = duration(wr.get("connect_timeout", "6s"), "web.connect_timeout")
    c.web_timeout = duration(wr.get("timeout", "20s"), "web.timeout")
    c.web_connect_tries = max(1, int(wr.get("connect_tries", 2)))
    ua = merged.get("user_agent")
    c.user_agent = str(ua).strip() or None if ua else None
    if c.user_agent:
        for s in c.sources:
            if not s.user_agent:
                s.user_agent = c.user_agent

    d = merged.get("dns", {}) or {}
    c.dns_listeners = [host_port(x) for x in d.get("listeners", []) or []]
    if d.get("forward"):
        c.dns_forward = _address(d["forward"], "dns.forward")
    c.dns_timeout = duration(d.get("timeout", "1s"), "dns.timeout")
    c.dns_max_ttl = min(duration(d.get("max_ttl", "7d"), "dns.max_ttl"), c.max_ttl)
    c.dns_stale_for = min(duration(d.get("stale_for", "1d"), "dns.stale_for"), MAX_STALE)
    c.dns_zones = []
    for z in d.get("zones", []) or []:
        if not z.get("name") or not z.get("zones"):
            raise ConfigError(f"dns.zones: each needs 'name' and 'zones' ({z!r})")
        c.dns_zones.append(DnsZone(
            name=str(z["name"]), zones=[str(x).strip(".").lower() for x in z["zones"]],
            ttl=min(duration(z.get("ttl", "1d"), f"dns zone {z['name']}: ttl"), c.max_ttl),
            negative_ttl=duration(z.get("negative_ttl", "1h"), f"dns zone {z['name']}: negative_ttl"),
            limits=Limits.parse(z.get("limits"), Limits(concurrency=4, interval=0.0)),
            servers=[_address(x, f"dns zone {z['name']}: servers") for x in z.get("servers", []) or []]))

    w = merged.get("whois", {}) or {}
    c.whois_listeners = []
    for li in w.get("listeners", []) or []:
        if "listen" not in li or "server" not in li:
            raise ConfigError(f"whois.listeners: each needs 'listen' and 'server' ({li!r})")
        c.whois_listeners.append(WhoisListener(host_port(li["listen"]), str(li["server"]).lower()))
    c.whois_ttl = min(duration(w.get("ttl", "7d"), "whois.ttl"), c.max_ttl)
    c.whois_negative_ttl = min(duration(w.get("negative_ttl", "1h"), "whois.negative_ttl"), c.whois_ttl)
    c.whois_timeout = duration(w.get("timeout", "30s"), "whois.timeout")
    c.whois_limits = Limits.parse(w.get("limits"), Limits(concurrency=1, interval=1.0))
    c.whois_rate_limit_patterns = [str(p) for p in w.get("rate_limit_patterns", []) or []]
    c.whois_no_match_patterns = [str(p) for p in w.get("no_match_patterns", []) or []]
    for p in c.whois_rate_limit_patterns + c.whois_no_match_patterns:
        try:
            re.compile(p)
        except re.error as e:
            raise ConfigError(f"whois pattern {p!r}: {e}") from None

    c.upstream_override = {str(k).lower(): str(v) for k, v in (merged.get("upstream_override") or {}).items()}
    if c.keep_for is not None:
        # an expired copy stands in for a failed lookup until it is keep_for old: each source keeps it
        # keep_for minus its own lifetime after expiry (unless it sets stale_for itself)
        def after_expiry(ttl: float) -> float:
            return min(max(c.keep_for - ttl, 0.0), MAX_STALE)
        for s in c.sources + [c.web]:
            if s.stale_for is None:
                s.stale_for = after_expiry(s.ttl)
        c.stale_for = after_expiry(c.whois_ttl)  # WHOIS answers, and any source without a lifetime of its own
    return c


def load(path: str | Path | None) -> Config:
    if path is None:
        return parse({})
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError(f"{p}: {e.strerror}") from None
    return parse(_load_yaml(text, str(p)), base_dir=p.resolve().parent)


def keep_expired(c: "Config") -> float:
    """How long the cache keeps expired answers of sources without their own ``stale_for`` (and of DNS)."""
    return max(c.stale_for, c.dns_stale_for)


def keep_by_source(c: "Config") -> dict[str, float]:
    """The sources that keep expired answers for a time of their own."""
    sources = c.sources + ([c.web] if c.web_listen else [])
    own = {s.name: s.stale_for for s in sources if s.stale_for is not None}
    for name in ("dns", "dns_lookup", "dns_direct"):  # DNS answers stand in only dns.stale_for after expiry
        own.setdefault(name, c.dns_stale_for)
    return own


WEB = "web"  # the source name of the web port's pages


def web_source(raw: dict, limits: Limits, max_ttl: float = MAX_TTL_CEILING) -> Source:
    """The web port's pages as one source: any site, any path. A page lives ``ttl`` (30 days, as
    domainfinder keeps them, whatever the site's Cache-Control says); 429s and 5xx answers are not
    stored, nor bot checks; a copy at most ``stale_for`` (7 days) old stands in for those and for a
    site that does not answer."""
    ttl = min(duration(raw.get("ttl", "30d"), "web.ttl"), max_ttl)
    return Source(
        name=WEB, hosts=["*"], ttl=ttl, negative_ttl=ttl, validate="web",
        cache_status=tuple(s for s in range(100, 500) if s != 429), negative_status=(),
        limits=limits, min_ttl=ttl,
        stale_for=None if raw.get("stale_for") is None else min(duration(raw["stale_for"], "web.stale_for"),
                                                                MAX_STALE),
        max_body=size(raw.get("max_body", "8MiB"), "web.max_body"))
