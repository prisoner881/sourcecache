"""The event log: what happened, one JSON object per line, all times in UTC.

    {"at": "2026-12-30T20:19:19.123Z", "level": "info", "program": "sourcecache", "event": "start", "text": "..."}

``level`` is info, warning or error; ``event`` is optional (start and finish mark a session). sourcecache writes its
own warnings, errors, starts and stops beside the database. Other programs append lines of the same form to files of
their own, named in ``admin.events``. The page /logs shows them all together, in the time zone of the browser.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import Counter, deque
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

LEVELS = ("info", "warning", "error")
MAX_BYTES = 4 * 1024 * 1024   # a file larger than this is set aside as <name>.1, over the one before
KEPT = 20000                  # events per file held in memory
SHOWN = 1000                  # most events one question gets
TEXT = 2000                   # characters of one event
SAME_FOR = 600.0              # seconds in which the same message is written once (the next one says how many)


def stamp(t: float | None = None) -> str:
    d = datetime.fromtimestamp(time.time() if t is None else t, timezone.utc)
    return d.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _utc(time_: str) -> str:
    """The same time in UTC, always in the same form, so that comparing the text compares the times."""
    t = datetime.fromisoformat(time_)
    return stamp((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())


def _parse(line: bytes) -> dict | None:
    """One line of a file, or None when it is not an event. A time without a zone is UTC."""
    try:
        d = json.loads(line)
        at = _utc(d["at"])
        level, text = d.get("level", "info"), d["text"]
        if level not in LEVELS or not isinstance(text, str):
            return None
        return {"at": at, "level": level, "program": str(d.get("program") or "other")[:60],
                "event": str(d.get("event") or "")[:20], "text": text[:TEXT]}
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return None


def append(path: Path, events: Iterable[dict]) -> None:
    """Adds events to a file; sets a full one aside first."""
    data = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events).encode()
    try:
        if path.stat().st_size + len(data) > MAX_BYTES:
            path.replace(path.with_name(path.name + ".1"))
    except FileNotFoundError:
        pass
    with open(path, "ab") as f:
        f.write(data)


class EventHandler(logging.Handler):
    """Notes sourcecache's own warnings and errors, and the messages logged with ``extra={"event": name}``."""

    def __init__(self, path: Path):
        super().__init__(logging.INFO)
        self.path = path
        self._same: dict[tuple, list] = {}   # message without its numbers -> [when written, how many since]

    def emit(self, record: logging.LogRecord) -> None:
        event = getattr(record, "event", "")
        if record.levelno < logging.WARNING and not event:
            return
        try:
            text, now = record.getMessage(), time.monotonic()
            if record.exc_info and record.exc_info[1] is not None:
                text += f": {type(record.exc_info[1]).__name__}: {record.exc_info[1]}"
            if event not in ("start", "finish"):
                key = (record.name, re.sub(r"\d+", "#", text))
                seen = self._same.get(key)
                if seen and now - seen[0] < SAME_FOR:
                    seen[1] += 1
                    return
                if seen and seen[1]:
                    text += f" ({seen[1]} more like this since the last entry)"
                if len(self._same) > 5000:
                    self._same = {k: v for k, v in self._same.items() if now - v[0] < SAME_FOR}
                self._same[key] = [now, 0]
            level = "error" if record.levelno >= logging.ERROR else \
                "warning" if record.levelno >= logging.WARNING else "info"
            append(self.path, [{"at": stamp(record.created), "level": level, "program": "sourcecache",
                                "event": event, "text": text[:TEXT]}])
        except Exception:  # noqa: BLE001 - a full disk must not stop the cache
            self.handleError(record)


class _File:
    """The events of one file, read on from where the last look ended."""

    def __init__(self, path: Path):
        self.path = path
        self.id: tuple = ()
        self.offset = 0
        self.events: deque[dict] = deque(maxlen=KEPT)
        self.problem = ""

    def refresh(self) -> None:
        self.problem = ""
        try:
            with open(self.path, "rb") as f:
                st = os.fstat(f.fileno())
                if (st.st_dev, st.st_ino) != self.id or st.st_size < self.offset:  # new, set aside or cut short
                    self.events.clear()
                    self.offset, self.id = 0, (st.st_dev, st.st_ino)
                    try:
                        with open(self.path.with_name(self.path.name + ".1"), "rb") as old:
                            self._take(old.read(2 * MAX_BYTES))
                    except FileNotFoundError:
                        pass
                f.seek(self.offset)
                data = f.read(2 * MAX_BYTES)
                whole = data.rfind(b"\n") + 1   # a line still being written waits for the next look
                self._take(data[:whole])
                self.offset += whole
        except FileNotFoundError:
            self.events.clear()
            self.id, self.offset = (), 0
        except OSError as e:
            self.problem = f"{self.path.name}: {e.strerror}"

    def _take(self, data: bytes) -> None:
        self.events.extend(e for e in map(_parse, data.splitlines()) if e)


class EventLog:
    def __init__(self, paths: Iterable[Path]):
        self.files = [_File(p) for p in paths]
        self._lock = threading.Lock()

    def query(self, program: str = "", level: str = "", text: str = "", since: str = "", until: str = "",
              limit: int = 100, offset: int = 0) -> dict:
        """The events that match, newest first, from number ``offset`` on. ``since`` and ``until`` are ISO times. ``level`` is the least severe one wanted; ``sessions`` asks
        for starts and finishes only. The counts tell what each choice would show with the other two as they are."""
        with self._lock:
            for f in self.files:
                f.refresh()
            events = sorted((e for f in self.files for e in f.events), key=lambda e: e["at"], reverse=True)
        first, last = since and _utc(since), until and _utc(until)
        events = [e for e in events if (not first or e["at"] >= first) and (not last or e["at"] <= last)]
        words = text.lower().split()
        if words:
            events = [e for e in events
                      if all(w in f"{e['program']} {e['event']} {e['text']}".lower() for w in words)]

        def fits(e: dict, lv: str) -> bool:
            if lv == "sessions":
                return e["event"] in ("start", "finish")
            return lv not in LEVELS or LEVELS.index(e["level"]) >= LEVELS.index(lv)
        programs = Counter(e["program"] for e in events if fits(e, level))
        mine = [e for e in events if not program or e["program"] == program]
        found = [e for e in mine if fits(e, level)]
        return {"events": found[offset:offset + max(1, min(limit, SHOWN))], "total": len(found), "programs": dict(programs),
                "levels": {lv: sum(fits(e, lv) for e in mine) for lv in ("", "sessions", "warning", "error")},
                "problems": [f.problem for f in self.files if f.problem]}
