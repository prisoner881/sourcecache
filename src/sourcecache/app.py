"""Wiring: store, outbound pool, cache service and listeners, started and stopped together."""

from __future__ import annotations

import asyncio
import logging
import signal
import time

from . import __version__
from .admin import AdminServer
from .certs import Authority
from .config import Config
from .events import EventHandler
from .outbound import OutboundPool, raise_file_limit
from .proxy import ProxyServer
from .service import CacheService
from .store import SQLiteStore
from .whois import WhoisServer
from .dnszones import DnsServer

log = logging.getLogger(__name__)

ROTATION_WAIT = 2.0  # start-up waits this long for the history of the rotation, then goes on without it


class App:
    def __init__(self, config: Config, check_public_ips: bool = True):
        self.config = config
        self.check_public_ips = check_public_ips
        self.store: SQLiteStore | None = None
        self.pool: OutboundPool | None = None
        self.service: CacheService | None = None
        self.ca: Authority | None = None
        self.proxy: ProxyServer | None = None
        self.whois: WhoisServer | None = None
        self.dns: DnsServer | None = None
        self.admin: AdminServer | None = None

    async def start(self) -> None:
        c = self.config
        if not c.ca_cert.exists() or not c.ca_key.exists():
            raise FileNotFoundError(f"no CA at {c.ca_cert}: run 'sourcecache init-ca' first")
        self.ca = Authority(c.ca_cert, c.ca_key)
        self.store = await SQLiteStore(c.database).open()
        self.pool = OutboundPool(c)
        await self.pool.start(check_public_ips=self.check_public_ips)
        self.pool.sink = self.store.record_refusal
        # host-wide rests double while a host keeps refusing; an answer or a quiet spell starts it over
        # (looking back past the longest rest, or a host resting a full day would start over)
        lookback = 2 * max(c.host_backoff_max, 86400.0)
        self.pool.host_streak.update(await self.store.host_streaks(time.time() - lookback))
        self.pool.answered_sink = self.store.host_answered
        n = self.pool.restore_availability(await self.store.availability())
        if n:
            log.info("%d host/interface pair(s) still unavailable from earlier refusals; resting them", n)
        self.service = CacheService(c, self.store, self.pool)
        self.service.start()
        # the rotation's history is not needed to answer: on a large database that was not in memory (the machine
        # has just started) reading it takes longer than the tools wait for the cache
        await asyncio.wait({self.service.restore_rotation()}, timeout=ROTATION_WAIT)
        self.whois = WhoisServer(c, self.service, self.pool)
        self.proxy = ProxyServer(c, self.service, self.ca, self.whois)
        self.dns = DnsServer(c, self.service.zones)
        self.admin = AdminServer(c, self.service, self.ca)
        await self.proxy.start()
        await self.whois.start()
        await self.dns.start()
        await self.admin.start()

    async def stop(self) -> None:
        for part in (self.proxy, self.whois, self.dns, self.admin):
            if part is not None:
                await part.close()
        if self.service is not None:
            await self.service.stop()
        if self.pool is not None:
            await self.pool.flush_refusals()
            if self.store is not None:
                await self.store.add_outcomes(self.pool.take_outcomes())
                await self.store.set_last_use(self.pool.take_used())
            await self.pool.close()
        if self.store is not None:
            await self.store.close()
        if self.ca is not None:
            self.ca.close()


async def serve(config: Config, check_public_ips: bool = True) -> None:
    notes = EventHandler(config.event_file) if config.event_file else None
    if notes:
        logging.getLogger("sourcecache").addHandler(notes)
    try:
        await _serve(config, check_public_ips)
    except Exception as e:
        log.error("sourcecache ended with an error: %s", e, extra={"event": "finish"})
        raise
    finally:
        if notes:
            logging.getLogger("sourcecache").removeHandler(notes)


async def _serve(config: Config, check_public_ips: bool) -> None:
    before, now = raise_file_limit()
    log.info("open files allowed: %d (was %d)", now, before)
    app = App(config, check_public_ips)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover - not on Linux
            pass
    await app.start()
    log.info("sourcecache " + __version__ + " running; %d sources, %d outbound interface(s)", len(config.sources), len(app.pool.ifaces),
             extra={"event": "start"})
    try:
        await stop.wait()
    finally:
        log.info("stopping")
        await app.stop()
        log.info("sourcecache stopped", extra={"event": "finish"})
