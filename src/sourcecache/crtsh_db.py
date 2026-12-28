"""crt.sh searches answered from crt.sh's public PostgreSQL database, the web API as fallback.

crt.sh is a web front end on a public, read-only database (guest@crt.sh:5432/certwatch).
The front end is often overloaded (HTML 404/502 pages for valid searches, timeouts on
organisation searches); the database answers the same searches directly. domainfinder
does the same: database first, web API when that fails.

Only requests whose web answer can be reproduced exactly are translated, with the SQL
crt.sh itself runs for them (as its showSQL=Y option prints it), including its row limit
and order, and rows formatted as the web API formats them:

  /?q=<domain pattern>&output=json   [&exclude=expired] [&deduplicate=Y]
  /?O=<organisation>&output=json     [&exclude=expired] [&deduplicate=Y]
  /?d=<certificate id>               (PEM, as application/pkix-cert)

One extension the web API does not have: ``&limit=<n>`` (at most 100,000) on a search runs it with
that row limit instead of the web API's 10,000 (domainfinder's database searches use 50,000). Such a
search is answered from the database only; when the database fails, the web API's answer (cut off at
10,000) is given but not stored, marked ``X-Crtsh-Route: web``.

A second extension splits a search too big for any row limit into windows the tool merges:
``&not_after_from=<YYYY-MM-DD>`` / ``&not_after_to=<YYYY-MM-DD>`` (certificate expiry, from inclusive, to
exclusive) and ``&id_from=<n>`` / ``&id_to=<n>`` (crt.sh certificate IDs, the same way). A windowed search
is answered like one with its own row limit (database only; the web API's rows, filtered to the window,
when the database fails, never stored).

Anything else goes to the web API unchanged. Any database failure (cannot connect,
connection limit, statement timeout) sends that request to the web API; three failures
in a row turn the database off for a while. Connections go through the outbound
interfaces like every other request.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import time
from urllib.parse import parse_qsl, urlencode

from .config import Limits
from .outbound import OutboundPool, OutIface, UpstreamError, UpstreamResponse
from .pgwire import PgConnection, PgError

log = logging.getLogger(__name__)

HOST, PORT, USER, DBNAME = "crt.sh", 5432, "guest", "certwatch"
POOL_HOST = "crt.sh:5432"  # the database's own per-interface limits and rest state
LIMITS = Limits(concurrency=1, interval=0.0)  # crt.sh limits guest connections per address
QUERY_TIMEOUT = 90.0
LIMIT_QUERY_TIMEOUT = 240.0  # a search with its own row limit; domainfinder waits 360 s, the web API may follow
FULL_RETRY_PAUSES = (3.0, 6.0, 12.0, 20.0)  # a patient search waits this long between tries when the pooler is full
WEB_LIMIT = 10_000  # the web API's row limit
MAX_LIMIT = 100_000
CONNECT_TIMEOUT = 15.0  # until the server greets us
TCP_TIMEOUT = 8.0  # until it accepts the connection: long enough for the third SYN (1 s, then 3 s, then 7 s)
CONNECT_TRIES = 3  # interfaces a patient search tries when a connection is not accepted (an ordinary one: 2)
FAILURES_BEFORE_PAUSE = 3
PAUSE = 600.0
MAX_IDLE = 30.0  # crt.sh drops idle guest connections; an older one is closed, not reused

_IDENTITY = {
    # crt.sh's identity search for ?q= (domain names)
    "q": "cai.NAME_VALUE ILIKE ('%' || $1 || '%')",
    # ?CN=: the subject's common name (Hypermass)
    "CN": "cai.NAME_VALUE ILIKE ('%' || $1 || '%')\n                      AND cai.NAME_TYPE = '2.5.4.3'",
    # ?O=: organisationName attributes
    "O": "plainto_tsquery('certwatch', $1) @@ to_tsvector('certwatch', cai.NAME_VALUE)\n"
         "                      AND cai.NAME_TYPE = '2.5.4.10'",
}
_EXPIRY = """
                      AND coalesce(x509_notAfter(cai.CERTIFICATE), 'infinity'::timestamp) >= date_trunc('year', now() AT TIME ZONE 'UTC')
                      AND x509_notAfter(cai.CERTIFICATE) >= now() AT TIME ZONE 'UTC'"""
_DEDUP_JOIN = """
                      LEFT JOIN certificate c2 ON (
                          x509_serialNumber(c2.CERTIFICATE) = x509_serialNumber(cai.CERTIFICATE)
                          AND c2.ISSUER_CA_ID = cai.ISSUER_CA_ID
                          AND c2.ID < cai.CERTIFICATE_ID
                          AND x509_tbscert_strip_ct_ext(c2.CERTIFICATE) = x509_tbscert_strip_ct_ext(cai.CERTIFICATE)
                      )"""
_DEDUP_WHERE = """
                      AND c2.ID IS NULL"""
SEARCH_SQL = """WITH ci AS (
    SELECT min(sub.CERTIFICATE_ID) ID,
           min(sub.ISSUER_CA_ID) ISSUER_CA_ID,
           array_agg(DISTINCT sub.NAME_VALUE) NAME_VALUES,
           x509_commonName(sub.CERTIFICATE) COMMON_NAME,
           x509_notBefore(sub.CERTIFICATE) NOT_BEFORE,
           x509_notAfter(sub.CERTIFICATE) NOT_AFTER,
           encode(x509_serialNumber(sub.CERTIFICATE), 'hex') SERIAL_NUMBER,
           count(sub.CERTIFICATE_ID)::bigint RESULT_COUNT
        FROM (SELECT cai.*
                  FROM certificate_and_identities cai{join}
                  WHERE plainto_tsquery('certwatch', $1) @@ identities(cai.CERTIFICATE)
                      AND {identity}{expiry}{dedup}
                  LIMIT {limit}
             ) sub
        GROUP BY sub.CERTIFICATE
)
SELECT ci.ISSUER_CA_ID,
        ca.NAME ISSUER_NAME,
        ci.COMMON_NAME,
        array_to_string(ci.NAME_VALUES, chr(10)) NAME_VALUE,
        ci.ID ID,
        ci.NOT_BEFORE,
        ci.NOT_AFTER,
        ci.SERIAL_NUMBER,
        ci.RESULT_COUNT
    FROM ci,
         ca
    WHERE ci.ISSUER_CA_ID = ca.ID
    ORDER BY NOT_BEFORE DESC, NAME_VALUE, ISSUER_NAME"""
CERT_SQL = "SELECT c.CERTIFICATE FROM certificate c WHERE c.ID = $1::bigint"

# ?q= values crt.sh treats as a domain search (not a certificate ID, hash, e-mail or IP address)
_DOMAIN_PATTERN = re.compile(r"^(?=.*[A-Za-z])[A-Za-z0-9_.\-]+$")
_HEXISH = re.compile(r"^[0-9A-Fa-f]{40}$|^[0-9A-Fa-f]{64}$")


WINDOW_PARAMS = ("not_after_from", "not_after_to", "id_from", "id_to")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def window(query: str) -> dict[str, str] | None:
    """The window a search asks for (sourcecache's extension): {} without one, None if one is malformed."""
    found: dict[str, str] = {}
    for k, v in parse_qsl(query, keep_blank_values=True):
        if k not in WINDOW_PARAMS:
            continue
        if k in found:
            return None
        if k.startswith("id_"):
            if not v.isdigit():
                return None
        else:
            if not _DATE.match(v):
                return None
            try:
                time.strptime(v, "%Y-%m-%d")
            except ValueError:
                return None
        found[k] = v
    return found


def _window_sql(w: dict[str, str]) -> str:
    """SQL conditions for a validated window (values are digits or dates, so safe to inline).
    The expiry is written exactly as crt.sh's certificate table is partitioned (by expiry date), so the
    database reads only the window's partitions; plain x509_notAfter() made it read all of them."""
    expiry = "coalesce(x509_notAfter(cai.CERTIFICATE), 'infinity'::timestamp)"
    parts = []
    if "not_after_from" in w:
        parts.append(f"{expiry} >= '{w['not_after_from']}'::timestamp")
    if "not_after_to" in w:
        parts.append(f"{expiry} < '{w['not_after_to']}'::timestamp")
    if "id_from" in w:
        parts.append(f"cai.CERTIFICATE_ID >= {int(w['id_from'])}")
    if "id_to" in w:
        parts.append(f"cai.CERTIFICATE_ID < {int(w['id_to'])}")
    return "".join(f"\n                      AND {p}" for p in parts)


def in_window(row: dict, w: dict[str, str]) -> bool:
    """Whether a web API row falls in the window (for the web fallback of a windowed search)."""
    until = str(row.get("not_after") or "")
    if "not_after_from" in w and until[:10] < w["not_after_from"]:
        return False
    if "not_after_to" in w and (not until or until[:10] >= w["not_after_to"]):
        return False
    try:
        cid = int(row.get("id") or 0)
    except (TypeError, ValueError):
        return False
    if "id_from" in w and cid < int(w["id_from"]):
        return False
    if "id_to" in w and cid >= int(w["id_to"]):
        return False
    return True


def extended(path: str, query: str) -> bool:
    """Whether a JSON search uses sourcecache's own parameters, which crt.sh does not know, well-formed or not."""
    pairs = parse_qsl(query, keep_blank_values=True)
    return ((path == "/json" or ("output", "json") in pairs)
            and any(k == "limit" or k in WINDOW_PARAMS for k, _ in pairs))


def database_only(query: str) -> bool:
    """A search the web API cannot answer in full: its own row limit or a window."""
    return requested_limit(query) is not None or bool(window(query))


def translate(path: str, query: str) -> tuple[str, str, list[str]] | None:
    """(kind, sql, params) for a request the database can answer exactly; None otherwise."""
    pairs = parse_qsl(query, keep_blank_values=True)
    params = dict(pairs)
    if path == "/json" and extended(path, query):
        params.setdefault("output", "json")  # crt.sh's other address for the same JSON search
    elif path not in ("", "/"):
        return None
    if len({k for k, _ in pairs}) != len(pairs):
        return None  # a repeated parameter
    if set(params) == {"d"}:
        return ("cert", CERT_SQL, [params["d"]]) if params["d"].isdigit() else None
    kinds = [k for k in ("q", "CN", "O") if k in params]
    if len(kinds) != 1 or params.get("output") != "json":
        return None
    kind = kinds[0]
    if set(params) - {kind, "output", "exclude", "deduplicate", "limit", *WINDOW_PARAMS}:
        return None
    win = window(query)
    if win is None:
        return None
    limit = requested_limit(query)
    if "limit" in params and limit is None:
        return None
    if params.get("exclude", "expired") != "expired" or params.get("deduplicate", "Y") != "Y":
        return None
    value = params[kind].strip()
    if kind == "CN" and "%" in value:
        return None
    if kind in ("q", "CN"):
        # crt.sh's front end searches "%.example.com" as "example.com" (same rows, checked live);
        # other % wildcards are left to the web API
        if value.startswith("%."):
            value = value[2:]
        if "%" in value or not _DOMAIN_PATTERN.match(value) or _HEXISH.match(value):
            return None
    if not value:
        return None
    dedup = "deduplicate" in params
    sql = SEARCH_SQL.format(identity=_IDENTITY[kind] + _window_sql(win),
                            expiry=_EXPIRY if "exclude" in params else "",
                            join=_DEDUP_JOIN if dedup else "", dedup=_DEDUP_WHERE if dedup else "",
                            limit=limit or WEB_LIMIT)
    return ("search", sql, [value])


def wider(path: str, query: str) -> tuple[str, list[str]] | None:
    """The searches whose answers hold everything this one asks for: (the domain, their queries). Hypermass
    asks ``?CN=example.com``, domainfinder ``?q=example.com`` and ``?q=%.example.com`` with a row limit:
    a certificate's common name is one of its identities, so theirs contain it. crt.sh's servers are not
    equally up to date, so all that are stored count together."""
    pairs = parse_qsl(query, keep_blank_values=True)
    params = dict(pairs)
    if path not in ("", "/") or len(params) != len(pairs) or params.get("output") != "json":
        return None
    if set(params) != {"CN", "output", "exclude"} or params["exclude"] != "expired":
        return None
    name = params["CN"].strip().lower()
    if not _DOMAIN_PATTERN.match(name) or _HEXISH.match(name):
        return None
    return name, [f"exclude=expired{limit}&output=json&q={sub}{name}" for sub in ("", "%.") for limit in ("&limit=50000", "")]


def common_names(bodies: list[bytes], name: str, now: float | None = None) -> bytes:
    """The answer to ``?CN=name&exclude=expired`` out of wider answers: each certificate once, newest first."""
    today = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() if now is None else now))
    rows: dict = {}
    for body in bodies:
        for r in json.loads(body):
            cn = str(r.get("common_name") or "")
            if name in cn.lower() and str(r.get("not_after") or "") >= today:
                rows[r.get("id")] = {k: v for k, v in r.items() if k != "common_name"} | {"name_value": cn}
    out = sorted(rows.values(), key=lambda r: str(r.get("not_before") or ""), reverse=True)
    return json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode()


def with_limit(sql: str, limit: int) -> str:
    """The same search SQL with another row limit."""
    return re.sub(r"LIMIT \d+", f"LIMIT {int(limit)}", sql, count=1)


def requested_limit(query: str) -> int | None:
    """The row limit a search asks for with sourcecache's ``limit`` extension; None without (or a bad one)."""
    values = [v for k, v in parse_qsl(query, keep_blank_values=True) if k == "limit"]
    if len(values) != 1 or not values[0].isdigit() or not 1 <= int(values[0]) <= MAX_LIMIT:
        return None
    return int(values[0])


def without_limit(query: str) -> str:
    """The same search for the web API, which has no ``limit`` and no window."""
    return urlencode([(k, v) for k, v in parse_qsl(query, keep_blank_values=True)
                      if k != "limit" and k not in WINDOW_PARAMS])


def truncated(body: bytes, limit: int) -> bool:
    """Whether a database answer reached its row limit (identities fetched, as crt.sh counts them)."""
    try:
        rows = json.loads(body)
    except ValueError:
        return False
    return sum(int(r.get("result_count") or 1) for r in rows) >= limit


def merge_earlier(body: bytes, earlier: bytes, current_only: bool = False, now: float | None = None) -> bytes:
    """A cut-off answer, plus what an earlier cut-off answer to the same search saw (domainfinder's rule).
    A search past the row limit returns an arbitrary part, another one each time; a certificate once
    logged stays a fact. Of the earlier rows, the latest one per name and common name is kept (with
    ``exclude=expired``, only those still valid)."""
    rows, old = json.loads(body), json.loads(earlier)

    def key(r: dict) -> tuple[str, str]:
        return str(r.get("name_value") or ""), str(r.get("common_name") or "")

    seen = {key(r) for r in rows}
    today = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() if now is None else now))
    kept: dict[tuple[str, str], dict] = {}
    for r in old:
        k, until = key(r), str(r.get("not_after") or "")
        if k in seen or (current_only and until < today):
            continue
        if k not in kept or until > str(kept[k].get("not_after") or ""):
            kept[k] = r
    return json.dumps([*rows, *kept.values()], separators=(",", ":"), ensure_ascii=False).encode()


def _timestamp(v: str | None) -> str | None:
    return None if v is None else v.replace(" ", "T", 1)


def search_json(columns: list[str], rows: list[list[str | None]]) -> bytes:
    """Rows -> the web API's JSON, byte for byte (key order, compact separators, UTF-8)."""
    idx = {c.lower(): i for i, c in enumerate(columns)}

    def num(row, name):
        v = row[idx[name]]
        return None if v is None else int(v)

    out = []
    for r in rows:
        out.append({
            "issuer_ca_id": num(r, "issuer_ca_id"),
            "issuer_name": r[idx["issuer_name"]],
            "common_name": r[idx["common_name"]],
            "name_value": r[idx["name_value"]],
            "id": num(r, "id"),
            "not_before": _timestamp(r[idx["not_before"]]),
            "not_after": _timestamp(r[idx["not_after"]]),
            "serial_number": r[idx["serial_number"]],
            "result_count": num(r, "result_count"),
        })
    return json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode()


def certificate_pem(bytea_text: str) -> bytes:
    """A bytea column in text form (\\x...) -> PEM as crt.sh serves it (64-character lines)."""
    if not bytea_text.startswith("\\x"):
        raise ValueError("unexpected bytea format")
    b64 = base64.b64encode(bytes.fromhex(bytea_text[2:])).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n").encode()


_FULL = object()  # crt.sh's pooler refused the connection: worth one retry


class CrtshDatabase:
    def __init__(self, pool: OutboundPool):
        self.pool = pool
        self._idle: dict[str, list[tuple[PgConnection, float]]] = {}
        self._failures = 0
        self.paused_until = 0.0
        self.answered = 0
        self.fallbacks: dict[str, int] = {}
        self.last_why = ""  # why the last request fell back

    def _fallback(self, why: str) -> None:
        self.last_why = why
        self.fallbacks[why] = self.fallbacks.get(why, 0) + 1

    def _park(self, iface: OutIface, conn: PgConnection) -> None:
        self._idle.setdefault(iface.name, []).append((conn, time.monotonic()))

    async def _connection(self, iface: OutIface, fresh: bool = False) -> tuple[PgConnection, bool]:
        """(connection, reused)."""
        idle = self._idle.get(iface.name) or []
        while idle and not fresh:
            conn, since = idle.pop()
            if not conn.broken and time.monotonic() - since < MAX_IDLE:
                return conn, True
            await conn.close()
        reader, writer = await self.pool.open_tcp(iface, HOST, PORT, TCP_TIMEOUT)
        try:
            return await PgConnection.start(reader, writer, USER, DBNAME, timeout=CONNECT_TIMEOUT), False
        except BaseException:
            writer.close()
            raise

    async def _query(self, iface: OutIface, sql: str, params: list[str], timeout: float = QUERY_TIMEOUT):
        """Run on a reused connection if there is one; if that fails at connection level, once more on a new one."""
        conn, reused = await self._connection(iface)
        try:
            return conn, await conn.query(sql, params, timeout)
        except PgError as e:
            if not (reused and e.fatal):
                e.conn = conn
                raise
            await conn.close()
        conn, _ = await self._connection(iface, fresh=True)
        try:
            return conn, await conn.query(sql, params, timeout)
        except PgError as e:
            e.conn = conn
            raise

    async def fetch(self, kind: str, sql: str, params: list[str], timeout: float = QUERY_TIMEOUT,
                    patient: bool = False) -> UpstreamResponse | None:
        """The answer from the database, or None: ask the web API instead.
        ``patient`` (searches with their own row limit, which the web API cannot answer in full): the
        database is asked even while paused, and a full pooler (crt.sh busy for everyone, not a fault
        here) is waited out several times instead of counting as a failure."""
        tried: set[str] = set()
        pauses = FULL_RETRY_PAUSES if patient else (0.0,)
        for pause in (*pauses, None):
            r = await self._fetch_once(kind, sql, params, tried, timeout, patient)
            if r is not _FULL:
                return r
            if pause is None:
                break
            if len(tried) >= len(self.pool.ifaces):
                tried.clear()
            await asyncio.sleep(pause)
        return None

    async def _fetch_once(self, kind: str, sql: str, params: list[str], tried: set[str],
                          timeout: float = QUERY_TIMEOUT, patient: bool = False):
        if time.monotonic() < self.paused_until and not patient:
            self._fallback("database paused after repeated failures")
            return None
        try:
            iface = await self.pool.acquire(POOL_HOST, LIMITS, tried)
            tried.add(iface.name)
        except Exception:
            self._fallback("every interface resting for the database")
            return None
        try:
            conn, result = await self._query(iface, sql, params, timeout)
        except Exception as e:  # noqa: BLE001 - any failure: the web API answers instead
            conn = getattr(e, "conn", None)
            what = f"{type(e).__name__}: {e}".strip(": ")  # some errors (a timeout) have no message
            fatal = not isinstance(e, PgError) or e.fatal
            if isinstance(e, PgError) and "max_client_conn" in str(e) and (patient or len(tried) < 2):
                # crt.sh's connection pooler is full for everyone right now; one more try, elsewhere
                self.pool.refused(POOL_HOST, iface, 0.0, kind="pooler_full", retry_from="default",
                                  detail=str(e), source="crtsh")
                if conn is not None:
                    await conn.close()
                self._fallback("pooler full (max_client_conn), retried")
                return _FULL
            if isinstance(e, PgError) and "max_client_conn" in str(e):
                # still full on the second try: the web API answers this one, but crt.sh being busy for
                # everyone is not a fault here, so it does not count towards pausing the database
                self.pool.refused(POOL_HOST, iface, 0.0, kind="pooler_full", retry_from="default",
                                  detail=str(e), source="crtsh")
                if conn is not None:
                    await conn.close()
                log.info("crt.sh database via %s: pooler still full; asking the web API", iface.name)
                self._fallback("pooler full (max_client_conn), web API")
                return None
            if isinstance(e, UpstreamError) and len(tried) < (CONNECT_TRIES if patient else 2):
                # a busy crt.sh drops some connection attempts and accepts the next: try once more, elsewhere
                self.pool.refused(POOL_HOST, iface, 0.0, kind="connect_error", retry_from="default",
                                  detail=what, source="crtsh")
                self._fallback("cannot connect, retried")
                return _FULL
            if conn is not None and fatal:
                await conn.close()
            elif conn is not None:
                self._park(iface, conn)
            self._failures += 1
            if self._failures >= FAILURES_BEFORE_PAUSE:
                self.paused_until = time.monotonic() + PAUSE
                log.info("crt.sh database: %d failures in a row; web API only for %.0fs", self._failures, PAUSE)
            if isinstance(e, PgError) and not e.fatal:
                why = f"query failed ({e.code or 'error'}: {str(e)[:60]})"
            elif isinstance(e, PgError):
                why = f"connection failed ({e.code or str(e)[:60]})"
            else:
                why = "cannot connect"
                self.pool.refused(POOL_HOST, iface, 60.0, kind="connect_error", retry_from="default",
                                  detail=what, source="crtsh")  # not from this interface for a minute
            log.info("crt.sh database via %s: %s: %s; asking the web API", iface.name, why, " ".join(what.split())[:160])
            self._fallback(why)
            return None
        finally:
            await self.pool.release(POOL_HOST, iface)
        self.pool.note(POOL_HOST, iface, "ok")
        self._park(iface, conn)
        self._failures = 0
        if kind == "cert":
            if not result.rows or result.rows[0][0] is None:
                self._fallback("certificate not in the database")
                return None  # let the web API answer (its own 404 page)
            body, ctype = certificate_pem(result.rows[0][0]), "application/pkix-cert"
        else:
            body, ctype = search_json(result.columns, result.rows), "application/json"
        self.answered += 1
        return UpstreamResponse(200, "OK", [("Content-Type", ctype), ("X-Crtsh-Route", "database")], body,
                                iface.name, HOST)

    def stats(self) -> dict:
        return {"answered": self.answered, "fallbacks": dict(self.fallbacks),
                "paused_for": max(0, round(self.paused_until - time.monotonic()))}

    async def close(self) -> None:
        for conns in self._idle.values():
            for c, _ in conns:
                await c.close()
        self._idle.clear()
