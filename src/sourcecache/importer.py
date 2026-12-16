"""Seed the cache from another tool's own cache.

``import_domainfinder`` reads domainfinder's SQLite cache (table ``kv``: key,
time, zlib-compressed JSON) and stores its HTTP GET answers for cached sources.
Every answer goes through the same checks as a live fetch: the source's
validation, credentials in the URL, the source's TTL counted from when
domainfinder fetched it, and the TTL floor. Answers already expired by those
rules, and answers older than what the cache already holds, are skipped.

Its web pages (``PAGE``, each redirect hop and the final page) go to the web port's
cache, and its crt.sh database searches (``CTDB``) become the same searches with
sourcecache's ``limit`` extension, so domainfinder can run without a cache of its own.
Answers that expired at most ``stale_for`` ago are imported too: they stand in when a
fresh lookup fails.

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
from urllib.parse import urlencode, urlsplit

from . import keys, ttl as ttlmod, validate
from .config import Config
from .crtsh_db import translate as crtsh_translate
from .outbound import DROP_RESPONSE
from .store import Entry, Store

DOMAINFINDER_MAX_BYTES = 20_000_000  # domainfinder stops reading a body past this: it may be cut off
DOMAINFINDER_PAGE_MAX_BYTES = 600_000  # ...and a web page's text past this
REDIRECTS = (301, 302, 303, 307, 308)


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
        await _import_pages(db, config, store, now, dry_run, imported, skipped)
        await _import_crtsh_db(db, config, store, now, dry_run, imported, skipped)
    finally:
        db.close()
    return imported, skipped


async def _put_newer(store: Store, entry: Entry, dry_run: bool, skipped: Counter) -> bool:
    held = await store.fetched_at(entry.key)
    if held is not None and held >= entry.fetched_at:
        skipped["cache already holds a newer answer"] += 1
        return False
    if not dry_run:
        await store.put(entry)
    return True


async def _import_pages(db, config: Config, store: Store, now: float, dry_run: bool,
                        imported: Counter, skipped: Counter) -> None:
    """domainfinder's web pages: every redirect hop and the final page, as the web port keeps them."""
    web = config.web
    if not config.web_listen:
        return
    oldest = now - web.ttl - web.stale_limit(config.stale_for)
    for k, fetched, raw in db.execute("SELECT k, t, v FROM kv WHERE k LIKE 'PAGE http%' AND t > ?", (oldest,)):
        try:
            doc = _decode_value(raw)
            hops, resp = doc["hops"], doc["resp"]
            status, text = int(resp["status"]), resp.get("text") or ""
            hdrs = [(str(h), str(v)) for h, v in (resp.get("headers") or {}).items()
                    if str(h).lower() not in DROP_RESPONSE]
        except (ValueError, KeyError, TypeError, zlib.error):
            skipped["web: unreadable entry"] += 1
            continue
        if not hops or not status:
            skipped["web: no answer"] += 1
            continue
        pages = []
        for hop in hops[:-1]:
            if int(hop.get("status") or 0) not in REDIRECTS or not hop.get("location"):
                break
            pages.append((hop["url"], int(hop["status"]), [("Location", hop["location"])], b""))
        else:
            if len(text) >= DOMAINFINDER_PAGE_MAX_BYTES:
                skipped["web: page may be cut off"] += 1
            else:
                hmap = {h.lower(): v for h, v in hdrs}
                try:
                    body = text.encode(_charset(hmap.get("content-type", "")))
                except (LookupError, UnicodeEncodeError):
                    body = None
                if body is None:
                    skipped["web: body not representable in its charset"] += 1
                else:
                    pages.append((hops[-1]["url"], status, hdrs, body))
        for url, st, hh, body in pages:
            verdict = validate.check(web, st, {h.lower(): v for h, v in hh}, body)
            if not verdict.store:
                skipped[f"web: not cacheable: {verdict.reason.split(' (')[0]}"] += 1
                continue
            parts = urlsplit(url)
            host = (parts.hostname or "").lower().rstrip(".")
            norm = keys.normalize(parts.scheme, host, parts.port, parts.path or "/", parts.query)
            e = Entry(key=keys.web_key(norm), source=web.name, host=host, request=f"GET {norm}", status=st,
                      headers=hh, body=body, fetched_at=fetched, expires_at=fetched + web.ttl, negative=False)
            if await _put_newer(store, e, dry_run, skipped):
                imported[web.name] += 1


async def _import_crtsh_db(db, config: Config, store: Store, now: float, dry_run: bool,
                           imported: Counter, skipped: Counter) -> None:
    """domainfinder's crt.sh database searches: the same search with sourcecache's ``limit``."""
    source = config.source_for("crt.sh", "/")
    if source is None or not source.crtsh_database:
        return
    oldest = now - source.ttl - source.stale_limit(config.stale_for)
    for k, fetched, raw in db.execute("SELECT k, t, v FROM kv WHERE k LIKE 'CTDB %' AND t > ?", (oldest,)):
        try:
            _, limit, params = k.split(" ", 2)
            params, rows = json.loads(params), _decode_value(raw)
            assert isinstance(params, dict) and isinstance(rows, list) and limit.isdigit()
        except (ValueError, AssertionError, zlib.error):
            skipped["crt.sh database: unreadable entry"] += 1
            continue
        query = urlencode(sorted({**params, "output": "json", "limit": limit}.items()))
        if crtsh_translate("/", query) is None:
            skipped["crt.sh database: not a search sourcecache runs"] += 1
            continue
        norm = keys.normalize("https", "crt.sh", None, "/", query)
        body = json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode()
        e = Entry(key=keys.http_key(norm), source=source.name, host="crt.sh", request=f"GET {norm}", status=200,
                  headers=[("Content-Type", "application/json"), ("X-Crtsh-Route", "database")], body=body,
                  fetched_at=fetched, expires_at=fetched + source.ttl, negative=False)
        if await _put_newer(store, e, dry_run, skipped):
            imported[f"{source.name} (database searches)"] += 1
