"""RDAP servers learned from the answers sourcecache caches.

Registries' RDAP answers name the sponsoring registrar's RDAP server in a ``related`` link, and IANA's
RDAP bootstrap file (``dns.json``) names every registry's. Many of those hosts fit no host pattern
(``cart-before.porkbun.horse``, ``www.webnames.ca``, ``keetmans.omadhina.co.na``), so sourcecache used
to refuse them as "not a source" and the tools asked them directly, uncached. Each base learned here
is served from then on: only RDAP lookups under that base path (``<base>domain/...``,
``<base>entity/...``, ``<base>nameserver/...``), because the same host often serves an ordinary
website too. Learned bases are kept in the database's ``meta`` table, so a restart keeps them.
"""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit

REGISTRAR = "registrar"  # named by a registry's answer: source rdap_registrar
REGISTRY = "registry"  # named by IANA's bootstrap file: source rdap_domain
META_KEY = "rdap_bases"
MAX_BASES = 20_000
LOOKUPS = ("domain/", "entity/", "nameserver/")
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _base(url: str) -> tuple[str, str] | None:
    """(host, base path ending in '/') of an https RDAP URL, or None for anything else."""
    try:
        u = urlsplit(url.strip())
    except ValueError:
        return None
    host = (u.hostname or "").lower().rstrip(".")
    if u.scheme != "https" or u.port not in (None, 443) or not _HOST.match(host) or host == "localhost":
        return None
    try:
        ipaddress.ip_address(host)
        return None  # never an address: 127.0.0.1 turns up in broken answers
    except ValueError:
        pass
    path = u.path or "/"
    low = path.lower()
    for word in LOOKUPS:  # a lookup URL: its base is what comes before domain/, entity/, nameserver/
        i = low.find("/" + word)
        if i >= 0:
            return host, path[:i + 1]
    return host, path if path.endswith("/") else path + "/"


class RdapBases:
    def __init__(self) -> None:
        self.bases: dict[str, dict[str, str]] = {}  # host -> {base path: kind}
        self.changed = False

    def __len__(self) -> int:
        return sum(len(v) for v in self.bases.values())

    def add(self, url: str, kind: str) -> bool:
        b = _base(url)
        if b is None or len(self) >= MAX_BASES:
            return False
        host, path = b
        known = self.bases.setdefault(host, {})
        if path in known and (known[path] == REGISTRY or kind == REGISTRAR):
            return False
        known[path] = kind if known.get(path) != REGISTRY else REGISTRY
        self.changed = True
        return True

    def has_host(self, host: str) -> bool:
        return host.lower().rstrip(".") in self.bases

    def kind(self, host: str, path: str) -> str | None:
        """The kind of the learned base this RDAP lookup falls under, or None."""
        for base, kind in self.bases.get(host.lower().rstrip("."), {}).items():
            if path.startswith(base) and path[len(base):].lower().startswith(LOOKUPS):
                return kind
        return None

    def learn(self, body: bytes, bootstrap: bool = False) -> int:
        """Bases named by one answer: a registry's RDAP answer, or IANA's bootstrap file."""
        try:
            data = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return 0
        if not isinstance(data, dict):
            return 0
        n = 0
        if bootstrap:
            for service in data.get("services") or []:
                if isinstance(service, list) and len(service) == 2 and isinstance(service[1], list):
                    n += sum(self.add(u, REGISTRY) for u in service[1] if isinstance(u, str))
            return n
        for link in data.get("links") or []:
            if (isinstance(link, dict) and link.get("rel") == "related" and isinstance(link.get("href"), str)
                    and "rdap" in str(link.get("type", "application/rdap+json")).lower()):
                n += self.add(link["href"], REGISTRAR)
        return n

    def dump(self) -> str:
        self.changed = False
        return json.dumps(self.bases, sort_keys=True)

    def load(self, text: str | None) -> None:
        try:
            raw = json.loads(text) if text else {}
        except ValueError:
            raw = {}
        for host, paths in (raw.items() if isinstance(raw, dict) else []):
            if isinstance(paths, dict):
                for path, kind in paths.items():
                    if kind in (REGISTRAR, REGISTRY) and _base(f"https://{host}{path}"):
                        self.bases.setdefault(host, {})[path] = kind
        self.changed = False
