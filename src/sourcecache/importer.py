"""Seed the cache from another tool's own cache.

``import_domainfinder`` reads domainfinder's SQLite cache (table ``kv``: key,
time, zlib-compressed JSON) and stores its HTTP GET answers for cached sources.
Every answer goes through the same checks as a live fetch: the source's
validation, credentials in the URL, the source's TTL counted from when
domainfinder fetched it, and the TTL floor. Answers already expired by those
rules, and answers older than what the cache already holds, are skipped.

domainfinder's WHOIS answers are not imported: one of its WHOIS paths keeps only
the first read of the reply, so a stored reply may be truncated.
"""

from __future__ import annotations

import json
import sqlite3
import time
import zlib
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from . import keys, ttl as ttlmod, validate
from .config import Config
from .outbound import DROP_RESPONSE
from .store import Entry, Store

DOMAINFINDER_MAX_BYTES = 20_000_000  # domainfinder stops reading a body past this: it may be cut off


def _charset(ctype: str) -> str:
    for part in ctype.split(";")[1:]:
        name, _, val = part.strip().partition("=")
        if name.strip().lower() == "charset" and val.strip():
            return val.strip().strip('"')
    return "utf-8"


def _decode_value(raw) -> object:
    if isinstance(raw, bytes):
        raw = zlib.decompress(raw).decode("utf-8")
    return json.loads(raw)


async def import_domainfinder(path: str | Path, config: Config, store: Store, *, dry_run: bool = False,
                              now: float | None = None) -> tuple[Counter, Counter]:
    """Returns (imported per source, skipped per reason)."""
    now = time.time() if now is None else now
    imported: Counter = Counter()
    skipped: Counter = Counter()
    db = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True)
    try:
        rows = db.execute("SELECT k, t, v FROM kv WHERE k LIKE 'GET http%'")
        for k, fetched, raw in rows:
            url = k[4:]
            parts = urlsplit(url)
            host = (parts.hostname or "").lower().rstrip(".")
            path_ = parts.path or "/"
            source = config.source_for(host, path_)
            if source is None:
                skipped["host or path not cached"] += 1
                continue
            if keys.has_credentials([], parts.query):
                skipped["credentials in the URL"] += 1
                continue
            try:
                doc = _decode_value(raw)
                status = int(doc["status"])
                text = doc.get("text") or ""
                hdrs = [(str(h), str(v)) for h, v in (doc.get("headers") or {}).items()
                        if str(h).lower() not in DROP_RESPONSE]
            except (ValueError, KeyError, TypeError, zlib.error):
                skipped["unreadable entry"] += 1
                continue
            if len(text) >= DOMAINFINDER_MAX_BYTES:
                skipped["body may be truncated"] += 1
                continue
            hmap = {h.lower(): v for h, v in hdrs}
            try:
                body = text.encode(_charset(hmap.get("content-type", "")))
            except (LookupError, UnicodeEncodeError):
                skipped["body not representable in its charset"] += 1
                continue
            verdict = validate.check(source, status, hmap, body, host, path_)
            if not verdict.store:
                skipped[f"not cacheable: {verdict.reason.split(' (')[0]}"] += 1
                continue
            stated = (ttlmod.from_http_headers(hmap, now=fetched) if config.honor_upstream_ttl
                      else ttlmod.HeaderTTL(None, False))
            if stated.no_store and source.honor_no_store:
                skipped["upstream said no-store"] += 1
                continue
            base = source.negative_ttl if verdict.negative else source.ttl
            floor = source.min_ttl if source.min_ttl is not None else config.min_ttl
            lifetime = ttlmod.effective(base, config.max_ttl, stated.seconds, verdict.stated_ttl, min_ttl=floor)
            if fetched + lifetime <= now - source.stale_limit(config.stale_for):
                skipped["expired too long ago to stand in for a failed lookup"] += 1
                continue
            norm = keys.normalize(parts.scheme, host, parts.port, path_, parts.query)
            key = keys.http_key(norm)
            held = await store.fetched_at(key)
            if held is not None and held >= fetched:
                skipped["cache already holds a newer answer"] += 1
                continue
            if not dry_run:
                await store.put(Entry(key=key, source=source.name, host=host, request=f"GET {norm}",
                                      status=status, headers=hdrs, body=body, fetched_at=fetched,
                                      expires_at=fetched + lifetime, negative=verdict.negative))
            imported[source.name] += 1
    finally:
        db.close()
    return imported, skipped
