"""The dashboard: one page (data/dashboard.html) and the light figures behind it (/dashboard.json).

/stats works out everything, which takes seconds and megabytes. The page asks again every few seconds, so it gets
only what is in memory, the count of stored answers (kept for a minute) and the kernel's own counters. Once a minute
the totals are noted as the change since the minute before; a day of these minutes makes the graphs. They are kept
in a small file beside the database, so that a restart does not empty the graphs.

Other programs can add a card: ``admin.panels`` names JSON files, read when the page asks:

    {"title": "Jobs", "updated": 1767100000, "note": "text", "facts": [["Running", "3"]],
     "columns": ["Name", "Done"], "rows": [["first", 12]]}

With ``"details": ["first"]`` (one name per row) a click on a row opens a panel beside the page. What it shows is read
from ``<card>.d/first.json`` when it opens; docs/README.md has the format.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import time
from collections import deque
from importlib import resources
from pathlib import Path

from .config import Config
from .service import CacheService

log = logging.getLogger(__name__)

STEP = 60.0           # seconds between two notes
MINUTES = 24 * 60     # notes kept
LOOKS = 12            # looks at the open connections per note
SAVE_EVERY = 5        # notes between two writes of the file
STORED_FOR = 60.0     # seconds the count of stored answers is good for
SHARE_FOR = 1.0       # seconds one result serves everybody who asks
PANEL_BYTES = 256 * 1024
DETAIL_BYTES = 1024 * 1024
ACTION_FOR = 900.0    # seconds after which an action that gives no sign of life may be asked for again
DETAIL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")  # becomes a file name: no way out of the folder
FIELDS = ("at", "requests", "hits", "upstream", "refused", "failed", "bytes_in", "bytes_out", "cpu", "memory",
          "opened_in", "opened_out", "open_in", "open_out")  # new ones go to the end: the file of an older version is kept
NET = Path("/sys/class/net")


def page(name: str = "dashboard") -> bytes:
    """A page of the admin port, with the style they share."""
    data = resources.files("sourcecache").joinpath("data")
    return data.joinpath(name + ".html").read_bytes().replace(b"/*style.css*/", data.joinpath("style.css").read_bytes())


def _counter(name: str, which: str) -> int | None:
    try:
        return int((NET / name / "statistics" / which).read_text())
    except (OSError, ValueError):
        return None


def _cpu() -> tuple[int, int] | None:
    """Processor time so far: (busy, all), in ticks."""
    try:
        with open("/proc/stat") as f:
            v = [int(x) for x in f.readline().split()[1:9]]
    except (OSError, ValueError):
        return None
    return sum(v) - v[3] - v[4], sum(v)


def _memory() -> dict | None:
    try:
        with open("/proc/meminfo") as f:
            m = {k: int(v.split()[0]) * 1024 for k, v in (line.split(":", 1) for line in f)}
        with open("/proc/self/status") as f:
            own = int(f.read().split("VmRSS:")[1].split()[0]) * 1024
        return {"total": m["MemTotal"], "available": m["MemAvailable"], "sourcecache": own}
    except (OSError, IndexError, KeyError, ValueError):
        return None


class Dashboard:
    def __init__(self, config: Config, service: CacheService):
        self.config = config
        self.service = service
        self.notes: deque[list] = deque(maxlen=MINUTES)
        self.file = Path(str(config.database) + ".dashboard.json")
        self._last: dict | None = None      # the totals at the last note
        self._cpu_last = _cpu()             # for the figure shown now
        self._cpu_note = self._cpu_last     # for the minute's figure
        self._cpu_now = 0.0
        self._stored: tuple[float, dict] = (float("-inf"), {})
        self._shared: tuple[float, bytes] = (float("-inf"), b"")
        self._looks: list[tuple[int, int]] = []   # open connections (in, out) since the last note
        self._lock = asyncio.Lock()
        self._task: asyncio.Task | None = None

    # -- the minutes ---------------------------------------------------------------------
    async def start(self) -> None:
        await asyncio.to_thread(self._load)
        self._last = self._totals()
        self._task = asyncio.create_task(self._run())

    async def close(self) -> None:
        if self._task is None:
            return
        self._task.cancel()
        await asyncio.gather(self._task, return_exceptions=True)
        await asyncio.to_thread(self._save, list(self.notes))

    async def _run(self) -> None:
        n = 0
        while True:
            try:
                for _ in range(LOOKS):
                    await asyncio.sleep(STEP / LOOKS)
                    self._looks.append(self.service.pool.connections.open_now())
                self.note()
                n += 1
                if n % SAVE_EVERY == 0:
                    await asyncio.to_thread(self._save, list(self.notes))
            except Exception:  # noqa: BLE001 - the graphs are never worth more than the cache
                log.exception("dashboard: a minute was not noted")

    def _totals(self) -> dict:
        """Counters since the start (the service's) or since boot (the interfaces')."""
        m, ifaces = self.service.metrics.values(), self.service.pool.ifaces
        rx = [_counter(i.name, "rx_bytes") for i in ifaces]
        tx = [_counter(i.name, "tx_bytes") for i in ifaces]
        return {"requests": sum(x.requests for x in m), "hits": sum(x.hits for x in m),
                "upstream": sum(x.upstream for x in m), "refused": sum(i.rate_limited for i in ifaces),
                "failed": sum(i.errors for i in ifaces),
                "bytes_in": sum(x or 0 for x in rx), "bytes_out": sum(x or 0 for x in tx),
                "opened_in": self.service.pool.connections.opened_in,
                "opened_out": self.service.pool.connections.opened_out}

    def note(self) -> None:
        now, last = self._totals(), self._last or {}
        self._last = now
        busy, mem = 0.0, _memory()
        c = _cpu()
        if c and self._cpu_note and c[1] > self._cpu_note[1]:
            busy = 100 * (c[0] - self._cpu_note[0]) / (c[1] - self._cpu_note[1])
        self._cpu_note = c
        # an interface that was taken down and up again counts from 0: no negative minute
        row = [max(0, now[k] - last.get(k, now[k])) for k in FIELDS[1:8]]
        looks, self._looks = self._looks or [self.service.pool.connections.open_now()], []
        self.notes.append([int(time.time()), *row, round(busy, 1),
                           round(100 * (1 - mem["available"] / mem["total"]), 1) if mem else 0.0,
                           *(max(0, now[k] - last.get(k, now[k])) for k in ("opened_in", "opened_out")),
                           *(round(sum(x[i] for x in looks) / len(looks), 1) for i in (0, 1))])

    def _load(self) -> None:
        try:
            d = json.loads(self.file.read_text())
            had = d.get("fields") or []
            if len(had) < 10 or had != list(FIELDS[:len(had)]):
                return
            more = [None] * (len(FIELDS) - len(had))   # not counted then
            old = time.time() - MINUTES * STEP
            self.notes.extend([*r, *more] for r in d["notes"]
                              if len(r) == len(had) and isinstance(r[0], (int, float))
                              and all(x is None or isinstance(x, (int, float)) for x in r)
                              and old < r[0] <= time.time())
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            log.warning("dashboard: %s is not readable (%s); the graphs start empty", self.file, e)

    def _save(self, notes: list) -> None:
        tmp = self.file.with_name(self.file.name + ".new")
        try:
            tmp.write_text(json.dumps({"fields": FIELDS, "notes": notes}))
            tmp.replace(self.file)
        except OSError as e:
            log.warning("dashboard: cannot write %s: %s", self.file, e)

    # -- the figures ---------------------------------------------------------------------
    async def figures(self) -> bytes:
        async with self._lock:  # several open pages share one result
            if time.monotonic() - self._shared[0] > SHARE_FOR:
                body = json.dumps(await self._figures()).encode()
                self._shared = (time.monotonic(), body)
            return self._shared[1]

    async def _count(self) -> dict:
        at, stored = self._stored
        if time.monotonic() - at > STORED_FOR:
            stored = await self.service.store.stats(hits=False)
            self._stored = (time.monotonic(), stored)
        return stored

    async def _figures(self) -> dict:
        from . import __version__
        svc, pool = self.service, self.service.pool
        stored = await self._count()
        files, panels = await asyncio.to_thread(self._disk), await asyncio.to_thread(self._panels)
        now, st = time.monotonic(), pool.stats()
        c = _cpu()
        if c and self._cpu_last and c[1] - self._cpu_last[1] > 50:
            self._cpu_now = 100 * (c[0] - self._cpu_last[0]) / (c[1] - self._cpu_last[1])
            self._cpu_last = c
        listen = self.config
        sources = []
        for n in sorted(set(svc.metrics) | set(stored)):
            m, s = svc.metrics.get(n), stored.get(n)
            sources.append({"name": n, "requests": m.requests if m else 0, "hits": m.hits if m else 0,
                            "upstream": m.upstream if m else 0, "errors": m.errors if m else 0,
                            "stale": m.stale if m else 0,
                            "entries": s.entries if s else 0, "bytes": s.bytes_stored if s else 0})
        # a host with a key is listed under "keys"; the others by how many addresses it is resting on
        resting = [{"host": h, "addresses": len(v), "seconds": round(max(v.values()))}
                   for h, v in st["resting"].items() if h not in st["keys"]]
        for h, until in pool.host_rest_until.items():
            if until > now and h not in st["resting"] and h not in st["keys"]:
                resting.append({"host": h, "addresses": len(pool.ifaces), "seconds": round(until - now)})
        return {
            "version": __version__, "at": time.time(), "uptime": int(time.time() - svc._started),
            "in_flight": len(svc._inflight), "connections": pool.connections.open_now(),
            "listen": {k: f"{v[0]}:{v[1]}" for k, v in
                       (("proxy", listen.proxy_listen), ("web pages", listen.web_listen),
                        *(("dns", d) for d in listen.dns_listeners[:1])) if v},
            "totals": self._totals(),
            "database": {**files, "entries": sum(s.entries for s in stored.values()),
                         "expired": sum(s.expired_unpruned for s in stored.values()),
                         "stored": sum(s.bytes_stored for s in stored.values()),
                         "original": sum(s.bytes_raw for s in stored.values())},
            "machine": {"cpu": round(self._cpu_now, 1), "cores": os.cpu_count(), "load": os.getloadavg()[0],
                        "memory": _memory()},
            "sources": sources,
            "interfaces": [{**{k: i[k] for k in ("name", "public_ip", "requests", "errors", "rate_limited")},
                            "bytes_in": _counter(i["name"], "rx_bytes"), "bytes_out": _counter(i["name"], "tx_bytes")}
                           for i in st["interfaces"]],
            "keys": [{"key": k, "sent": v["sent"], "refused": v["refused"], "seconds": round(v["resting_for"])}
                     for k, v in st["keys"].items()],
            "resting": sorted(resting, key=lambda r: (-r["addresses"], -r["seconds"], r["host"]))[:200],
            "resting_hosts": len(resting),
            "history": {"fields": FIELDS, "step": STEP, "notes": list(self.notes)},
            "panels": panels,
        }

    def _disk(self) -> dict:
        db = str(self.config.database)

        def size(p: str) -> int:
            try:
                return os.path.getsize(p)
            except OSError:
                return 0
        try:
            d = shutil.disk_usage(os.path.dirname(os.path.abspath(db)))
            disk = {"disk_total": d.total, "disk_free": d.free}
        except OSError:
            disk = {"disk_total": 0, "disk_free": 0}
        return {"file": size(db) + size(db + "-wal"), **disk}

    @staticmethod
    def _read(p: Path, most: int) -> tuple[bytes, dict]:
        with open(p, "rb") as f:
            raw = f.read(most + 1)
        if len(raw) > most:
            raise ValueError(f"larger than {most // 1024} KB")
        d = json.loads(raw)
        if not isinstance(d, dict):
            raise ValueError("not a JSON object")
        return raw, d

    @staticmethod
    def _details(d: dict) -> list[str]:
        """The names of the rows' detail files, one per row, or nothing."""
        names, rows = d.get("details"), (d.get("rows") or [])[:500]
        if not isinstance(names, list) or len(names) < len(rows):
            return []
        names = names[:len(rows)]
        return names if all(isinstance(n, str) and DETAIL_NAME.fullmatch(n) for n in names) else []

    async def detail(self, card: str, row: str) -> bytes | None:
        """The details of one row of a card, as its program wrote them. None: no such row, or nothing readable."""
        return await asyncio.to_thread(self._detail, card, row)

    def _detail(self, card: str, row: str) -> bytes | None:
        try:
            p = self.config.admin_panels[int(card)] if card.isdecimal() else None
            if p is None or row not in self._details(self._read(p, PANEL_BYTES)[1]):
                return None
            return self._read(p.with_name(p.stem + ".d") / (row + ".json"), DETAIL_BYTES)[0]
        except (OSError, ValueError, TypeError, IndexError):
            return None

    # -- buttons -------------------------------------------------------------------------
    def _action_file(self, card: str, row: str) -> Path | None:
        if not card.isdecimal() or int(card) >= len(self.config.admin_panels) or not DETAIL_NAME.fullmatch(row):
            return None
        p = self.config.admin_panels[int(card)]
        return p.with_name(p.stem + ".d") / "actions" / (row + ".json")

    async def action(self, card: str, row: str) -> dict | None:
        """How far the last button pressed for this row is, as the card's program wrote it."""
        return await asyncio.to_thread(self._action, card, row)

    def _action(self, card: str, row: str) -> dict | None:
        p = self._action_file(card, row)
        try:
            return self._read(p, PANEL_BYTES)[1] if p else None
        except (OSError, ValueError):
            return None

    async def ask(self, card: str, row: str, name: str) -> tuple[int, dict]:
        """A button was pressed: leaves the wish for the card's program, which does it and writes back how it went.
        Only the actions that the row's details offer. Returns the HTTP status and the answer."""
        async with self._lock:
            return await asyncio.to_thread(self._ask, card, row, name)

    def _ask(self, card: str, row: str, name: str) -> tuple[int, dict]:
        raw = self._detail(card, row)
        offered = (json.loads(raw).get("actions") or []) if raw else []
        if not any(isinstance(a, dict) and a.get("name") == name for a in offered):
            return 404, {"text": "This row does not offer that."}
        p, last = self._action_file(card, row), self._action(card, row)
        assert p is not None
        if last and last.get("state") in ("asked", "working") and time.time() - float(last.get("updated") or 0) < ACTION_FOR:
            return 409, last
        want = {"action": name, "state": "asked", "text": "Asked for…", "at": time.time(), "updated": time.time()}
        try:
            p.parent.mkdir(exist_ok=True)
            tmp = p.with_name(p.name + ".ask")
            tmp.write_text(json.dumps(want))
            tmp.replace(p)
        except OSError as e:
            return 500, {"text": f"The wish could not be written: {e.strerror}"}
        log.info("dashboard: %s asked for %s", name, row, extra={"event": "action"})
        return 202, want

    def _panels(self) -> list[dict]:
        """The cards of other programs. One that is missing or broken says so on its card and harms nothing."""
        out = []
        for p in self.config.admin_panels:
            try:
                d = self._read(p, PANEL_BYTES)[1]
                out.append({"title": str(d.get("title") or p.stem), "updated": float(d.get("updated") or 0),
                            "note": str(d.get("note") or ""),
                            "facts": [[str(a), str(b)] for a, b in d.get("facts") or []],
                            "columns": [str(x) for x in d.get("columns") or []],
                            "rows": [[x if isinstance(x, (int, float)) else str(x) for x in r]
                                     for r in (d.get("rows") or [])[:500]],
                            "details": self._details(d)})
            except (OSError, ValueError, TypeError) as e:
                out.append({"title": p.stem, "updated": 0, "note": f"no figures: {e}", "facts": [], "columns": [],
                            "rows": [], "details": []})
        return out
