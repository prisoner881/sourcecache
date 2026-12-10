"""Wiring: store, outbound pool, cache service and listeners, started and stopped together."""

from __future__ import annotations

import asyncio
import logging
import signal

from .admin import AdminServer
from .certs import Authority
from .config import Config
from .outbound import OutboundPool
from .proxy import ProxyServer
from .service import CacheService
from .store import SQLiteStore
from .whois import WhoisServer

log = logging.getLogger(__name__)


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
        self.admin: AdminServer | None = None

    async def start(self) -> None:
        c = self.config
        if not c.ca_cert.exists() or not c.ca_key.exists():
            raise FileNotFoundError(f"no CA at {c.ca_cert}: run 'sourcecache init-ca' first")
        self.ca = Authority(c.ca_cert, c.ca_key)
        self.store = await SQLiteStore(c.database).open()
        self.pool = OutboundPool(c)
        await self.pool.start(check_public_ips=self.check_public_ips)
        n = self.pool.import_rests(await self.store.load_rests())
        if n:
            log.info("restored %d interface rest(s) from the last run", n)
        self.service = CacheService(c, self.store, self.pool)
        self.service.start()
        self.proxy = ProxyServer(c, self.service, self.ca)
        self.whois = WhoisServer(c, self.service, self.pool)
        self.admin = AdminServer(c, self.service, self.ca)
        await self.proxy.start()
        await self.whois.start()
        await self.admin.start()

    async def stop(self) -> None:
        for part in (self.proxy, self.whois, self.admin):
            if part is not None:
                await part.close()
        if self.service is not None:
            await self.service.stop()
        if self.pool is not None:
            if self.store is not None:
                try:
                    await self.store.save_rests(self.pool.export_rests())
                except Exception:  # noqa: BLE001 - shutting down
                    log.exception("could not save interface rests")
            await self.pool.close()
        if self.store is not None:
            await self.store.close()
        if self.ca is not None:
            self.ca.close()


async def serve(config: Config, check_public_ips: bool = True) -> None:
    app = App(config, check_public_ips)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover - not on Linux
            pass
    await app.start()
    log.info("sourcecache running; %d sources, %d outbound interface(s)", len(config.sources), len(app.pool.ifaces))
    try:
        await stop.wait()
    finally:
        log.info("stopping")
        await app.stop()
