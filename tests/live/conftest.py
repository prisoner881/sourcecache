"""A sourcecache running against the real sources, for ``pytest --live``.

One instance (own CA) serves every live test. It sends through the
``outbound.interfaces`` of ./sourcecache.yaml, or the default route.

The cache persists between runs: the instance uses the database of
./sourcecache.yaml (default ./sourcecache.sqlite), so answers fetched in one run are
hits in the next and expire on their own TTLs. A test that needs a fresh fetch
clears only its own entries (Live.purge_url / purge_key). SOURCECACHE_TEST_FRESH=1
gives the whole run an empty database of its own instead.
The User-Agent for SEC and Wikidata comes from $SOURCECACHE_TEST_USER_AGENT or
the ``user_agent`` of the ``sec`` source in ./sourcecache.yaml; without one the
tests that need it are skipped.
"""

import asyncio
import json
import os
import ssl
import threading
import time
from pathlib import Path

import httpx
import pytest
import yaml

from sourcecache import certs, config
from sourcecache.app import App

from ..conftest import free_port

REPO = Path(__file__).resolve().parents[2]


def local_config() -> dict:
    local = REPO / "sourcecache.yaml"
    return (yaml.safe_load(local.read_text()) or {}) if local.exists() else {}


def cache_database(tmp: Path) -> str:
    if os.environ.get("SOURCECACHE_TEST_FRESH") == "1":
        return str(tmp / "cache.sqlite")
    path = Path(str((local_config().get("database") or {}).get("path") or "sourcecache.sqlite"))
    return str(path if path.is_absolute() else REPO / path)


def configured_interfaces() -> list:
    return list(((local_config().get("outbound") or {}).get("interfaces")) or [])


def configured_user_agent() -> str | None:
    ua = os.environ.get("SOURCECACHE_TEST_USER_AGENT", "").strip()
    if ua:
        return ua
    if local_config().get("user_agent"):
        return str(local_config()["user_agent"])
    for s in local_config().get("sources") or []:
        if s.get("name") == "sec" and s.get("user_agent"):
            return str(s["user_agent"])
    return None


class Live:
    """sourcecache on its own event loop in a thread, plus clients for the tests."""

    def __init__(self, tmp: Path, user_agent: str | None):
        self.tmp = tmp
        self.user_agent = user_agent
        self.proxy_port, self.admin_port, self.whois_port = free_port(), free_port(), free_port()
        self.dns_port = free_port()
        certs.create_ca(tmp / "ca.pem", tmp / "ca.key")
        sources = []
        self.config = config.parse({
            "listen": {"proxy": f"127.0.0.1:{self.proxy_port}", "admin": f"127.0.0.1:{self.admin_port}"},
            "ca": {"cert": "ca.pem", "key": "ca.key"},
            "database": {"path": cache_database(tmp)},
            # with configured interfaces, check at start that each has its own public IP
            "outbound": {"interfaces": configured_interfaces()} if configured_interfaces()
                        else {"public_ip_check": {"url": None}},
            "dns": {"listeners": [f"127.0.0.1:{self.dns_port}"]},
            "whois": {"listeners": [{"listen": f"127.0.0.1:{self.whois_port}",
                                     "server": "whois.verisign-grs.com"}]},
            "sources": sources,
            **({"user_agent": user_agent} if user_agent else {}),
        }, base_dir=tmp)
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.app = App(self.config, check_public_ips=bool(self.config.interfaces))
        self.started = time.time()

    def call(self, coro, timeout=60):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def start(self):
        self.thread.start()
        self.call(self.app.start())
        self.proxy = f"http://127.0.0.1:{self.proxy_port}"
        # trusts only the sourcecache CA: every cached host must be intercepted
        self.client = httpx.Client(proxy=self.proxy, verify=ssl.create_default_context(cafile=str(self.tmp / "ca.pem")),
                                   timeout=120)

    def stop(self):
        self.client.close()
        try:
            self.call(self.app.stop())
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(10)

    def sql(self, query, *args):
        def q():
            return self.app.store._conn().execute(query, args).fetchall()
        return self.call(self.app.store._run(q))

    def purge_key(self, key: bytes) -> None:
        self.call(self.app.store.purge(key=key))

    def purge_url(self, *urls: str) -> None:
        """Forget cached answers for these GET URLs: the next request goes upstream."""
        from urllib.parse import urlsplit

        from sourcecache import keys
        for url in urls:
            p = urlsplit(url)
            self.purge_key(keys.http_key(keys.normalize(p.scheme, p.hostname, p.port, p.path or "/", p.query)))

    def stats(self) -> dict:
        return httpx.get(f"http://127.0.0.1:{self.admin_port}/stats", timeout=10).json()


@pytest.fixture(scope="session")
def live(tmp_path_factory):
    lv = Live(tmp_path_factory.mktemp("live"), configured_user_agent())
    lv.start()
    try:
        yield lv
    finally:
        out = os.environ.get("SOURCECACHE_TEST_STATS")  # the runner keeps each run's final /stats
        if out:
            try:
                Path(out).write_text(json.dumps(lv.stats(), indent=1, default=str))
            except Exception:  # noqa: BLE001 - reporting only
                pass
        lv.stop()


@pytest.fixture
def needs_user_agent(live):
    if not live.user_agent:
        pytest.skip("no User-Agent: set SOURCECACHE_TEST_USER_AGENT or sec.user_agent in ./sourcecache.yaml")
