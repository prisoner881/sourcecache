"""crt.sh searches from its PostgreSQL database, with the web API as fallback."""

import asyncio
import json
import struct
import threading

import httpx
import pytest

from sourcecache.outbound import UpstreamError
from sourcecache import crtsh_db

from .conftest import free_port
from .test_e2e import FAST, run, running

CERT_DER = bytes(range(256)) * 3  # 768 bytes: several PEM lines
ROWS = [
    ["204411", "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA OV R36", "*.example.com",
     "a.example.com\nexample.com", "27209383802", "2026-06-15 00:00:00", "2026-12-30 23:59:59",
     "36c8213524b7847417eec3d5571b9baf", "1"],
    ["16418", "C=US, O=Let's Encrypt, CN=R3", "b.example.com", "b.example.com", "1234", "2025-01-02 03:04:05",
     "2025-04-02 03:04:04", "0a", "2"],
]
COLUMNS = ["issuer_ca_id", "issuer_name", "common_name", "name_value", "id", "not_before", "not_after",
           "serial_number", "result_count"]
API_JSON = (b'[{"issuer_ca_id":204411,"issuer_name":"C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication '
            b'CA OV R36","common_name":"*.example.com","name_value":"a.example.com\\nexample.com","id":27209383802,'
            b'"not_before":"2026-06-15T00:00:00","not_after":"2026-12-30T23:59:59",'
            b'"serial_number":"36c8213524b7847417eec3d5571b9baf","result_count":1},'
            b'{"issuer_ca_id":16418,"issuer_name":"C=US, O=Let\'s Encrypt, CN=R3","common_name":"b.example.com",'
            b'"name_value":"b.example.com","id":1234,"not_before":"2025-01-02T03:04:05",'
            b'"not_after":"2025-04-02T03:04:04","serial_number":"0a","result_count":2}]')


# -- translation and formatting ---------------------------------------------------------

@pytest.mark.parametrize("query,kind", [
    ("q=example.com&output=json", "search"),
    ("output=json&q=%25.example.com&exclude=expired", "search"),
    ("q=example.com&output=json&deduplicate=Y", "search"),
    ("O=Comcast%20Corporation&output=json&exclude=expired", "search"),
    ("CN=example.com&output=json&exclude=expired", "search"),
    ("d=27209383802", "cert"),
])
def test_translated(query, kind):
    t = crtsh_db.translate("/", query)
    assert t is not None and t[0] == kind


@pytest.mark.parametrize("query", [
    "q=example.com",                                  # HTML page, not JSON
    "q=example.com&output=json&exclude=valid",        # unknown exclude
    "q=example.com&output=json&match=LIKE",           # other search options
    "q=example.com&O=Acme&output=json",               # two identities
    "q=123456&output=json",                           # a certificate ID search
    "q=" + "ab" * 32 + "&output=json",                # a SHA-256 search
    "q=user@example.com&output=json",                 # an e-mail search
    "q=%25example.com&output=json",                   # other wildcards: the web API
    "q=a.%25.example.com&output=json",
    "CN=%25.example.com&output=json",
    "q=&output=json",
    "d=abc",
    "d=1&d=2",
    "id=1",
])
def test_not_translated(query):
    assert crtsh_db.translate("/", query) is None


def test_search_sql_matches_crtsh():
    _, sql, params = crtsh_db.translate("/", "q=%25.example.com&output=json&exclude=expired&deduplicate=Y")
    assert params == ["example.com"]  # crt.sh's front end searches %.example.com as example.com
    assert "LIMIT 10000" in sql and "ORDER BY NOT_BEFORE DESC, NAME_VALUE, ISSUER_NAME" in sql
    assert "x509_notAfter(cai.CERTIFICATE) >= now()" in sql and "c2.ID IS NULL" in sql
    _, sql, _ = crtsh_db.translate("/", "O=Acme&output=json")
    assert "NAME_TYPE = '2.5.4.10'" in sql and "now()" not in sql and "c2" not in sql


def test_json_is_byte_for_byte_the_api():
    assert crtsh_db.search_json(COLUMNS, ROWS) == API_JSON
    assert crtsh_db.search_json(COLUMNS, []) == b"[]"


def test_certificate_pem():
    pem = crtsh_db.certificate_pem("\\x" + CERT_DER.hex()).decode()
    lines = pem.splitlines()
    assert lines[0] == "-----BEGIN CERTIFICATE-----" and lines[-1] == "-----END CERTIFICATE-----"
    assert all(len(ln) == 64 for ln in lines[1:-2]) and 0 < len(lines[-2]) <= 64 and pem.endswith("\n")


# -- a fake crt.sh database ---------------------------------------------------------------

class FakePg:
    """Speaks enough of the PostgreSQL protocol: trust login, Parse/Bind/Describe/Execute/Sync."""

    def __init__(self, mode="ok"):
        self.mode = mode  # ok | error | close | silent
        self.queries: list[tuple[str, list[str]]] = []
        self.port = free_port()
        self.loop = asyncio.new_event_loop()
        self.ready = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()
        self.ready.wait(5)

    def _run(self):
        asyncio.set_event_loop(self.loop)

        async def main():
            await asyncio.start_server(self._client, "127.0.0.1", self.port)
            self.ready.set()
            await asyncio.Event().wait()
        self.loop.run_until_complete(main())

    @staticmethod
    def msg(kind, payload=b""):
        return kind + struct.pack("!i", len(payload) + 4) + payload

    async def _client(self, reader, writer):
        n = struct.unpack("!i", await reader.readexactly(4))[0]
        await reader.readexactly(n - 4)
        if self.mode == "close":
            writer.close()
            return
        if self.mode.startswith("full"):  # crt.sh's pooler, full for everyone: refuses N logins
            left = int(self.mode.split(":")[1])
            if left > 0:
                self.mode = f"full:{left - 1}"
                err = b"SFATAL\x00C08P01\x00Mno more connections allowed (max_client_conn)\x00\x00"
                writer.write(self.msg(b"E", err))
                await writer.drain()
                writer.close()
                return
        if self.mode == "silent":  # accepts the connection and never replies
            await asyncio.sleep(30)
            writer.close()
            return
        writer.write(self.msg(b"R", struct.pack("!i", 0)) + self.msg(b"S", b"server_version\x0016\x00")
                     + self.msg(b"Z", b"I"))
        sql, params = "", []
        while True:
            try:
                head = await reader.readexactly(5)
            except asyncio.IncompleteReadError:
                return
            kind, ln = head[:1], struct.unpack("!i", head[1:])[0]
            body = await reader.readexactly(ln - 4)
            if kind == b"P":
                sql = body.split(b"\0")[1].decode()
            elif kind == b"B":
                pos = body.index(b"\0") + 1
                pos = body.index(b"\0", pos) + 1
                nfmt = struct.unpack("!h", body[pos:pos + 2])[0]
                pos += 2 + 2 * nfmt
                count = struct.unpack("!h", body[pos:pos + 2])[0]
                pos += 2
                params = []
                for _ in range(count):
                    size = struct.unpack("!i", body[pos:pos + 4])[0]
                    params.append(body[pos + 4:pos + 4 + size].decode())
                    pos += 4 + size
            elif kind == b"S":
                self.queries.append((sql, params))
                if self.mode == "error" or (self.mode == "slow_large" and "LIMIT 50000" in sql):
                    err = b"SERROR\x00C57014\x00Mcanceling statement due to statement timeout\x00\x00"
                    writer.write(self.msg(b"E", err) + self.msg(b"Z", b"I"))
                    continue
                if "c.CERTIFICATE FROM certificate" in sql:
                    cols, rows = ["certificate"], [["\\x" + CERT_DER.hex()]] if params[0] == "42" else []
                else:
                    cols, rows = COLUMNS, ROWS
                out = self.msg(b"1") + self.msg(b"2")
                desc = struct.pack("!h", len(cols)) + b"".join(
                    c.encode() + b"\0" + struct.pack("!ihihih", 0, 0, 25, -1, -1, 0) for c in cols)
                out += self.msg(b"T", desc)
                for r in rows:
                    out += self.msg(b"D", struct.pack("!h", len(r)) + b"".join(
                        struct.pack("!i", len(v.encode())) + v.encode() for v in r))
                writer.write(out + self.msg(b"C", b"SELECT 2\x00") + self.msg(b"Z", b"I"))
            elif kind == b"X":
                writer.close()
                return


def _db_config(upstream, pg):
    base = f"http://127.0.0.1:{upstream.port}"
    return {
        "sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": True}],
        "upstream_override": {"crt.sh": base, "crt.sh:5432": f"127.0.0.1:{pg.port}"},
    }


def test_search_and_certificate_come_from_the_database(tmp_path, upstream):
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            r1 = await c.get("https://crt.sh/?q=example.com&output=json")
            r2 = await c.get("https://crt.sh/?output=json&q=example.com")
            assert r1.status_code == 200 and r1.content == API_JSON
            assert r1.headers["x-source-cache"] == "MISS; source=crtsh" and r1.headers["x-crtsh-route"] == "database"
            assert r2.headers["x-source-cache"] == "HIT; source=crtsh" and r2.content == API_JSON
            cert = await c.get("https://crt.sh/?d=42")
            assert cert.headers["content-type"] == "application/pkix-cert"
            assert cert.text.startswith("-----BEGIN CERTIFICATE-----\n")
            assert upstream.count() == 0  # the web API was never asked
            assert pg.queries[0][1] == ["example.com"] and pg.queries[1][1] == ["42"]
            st = await app.service.stats()
            assert st["sources"]["crtsh"]["database"] == 2
            assert st["crtsh_database"]["answered"] == 2

    run(t())


def test_database_errors_fall_back_to_the_web_api(tmp_path, upstream):
    pg = FakePg(mode="error")

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=example.com&output=json")
            assert r.status_code == 200 and "x-crtsh-route" not in r.headers
            assert json.loads(r.content)[0]["q"] == "q=example.com&output=json"  # the fake web API's answer
            assert upstream.count() == 1 and len(pg.queries) == 1
            fb = (await app.service.stats())["crtsh_database"]["fallbacks"]
            assert any("57014" in k for k in fb), fb
            # a certificate missing from the database: the web API answers (its own 404)
            pg.mode = "ok"
            await c.get("https://crt.sh/?d=7")
            assert upstream.count() == 2

    run(t())


def test_unreachable_database_pauses_after_three_failures(tmp_path, upstream):
    pg = FakePg(mode="close")

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            for n in range(5):
                r = await c.get(f"https://crt.sh/?q=host{n}.example.com&output=json")
                assert r.status_code == 200
            st = (await app.service.stats())["crtsh_database"]
            assert st["answered"] == 0 and st["paused_for"] > 0
            assert upstream.count() == 5

    run(t())


def test_a_dropped_connection_attempt_is_tried_again_elsewhere(tmp_path, upstream, monkeypatch):
    """Dec 23: a busy crt.sh:5432 dropped 40 connection attempts in an hour, never from one address in
    particular; three in a row paused the database and 75 searches went to the web API."""
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            real, dropped = app.pool.open_tcp, []

            async def drop_first(iface, host, port, timeout):
                if not dropped:
                    dropped.append(iface.name)
                    raise UpstreamError(f"{host}:{port}: cannot connect ()")
                return await real(iface, host, port, timeout)

            monkeypatch.setattr(app.pool, "open_tcp", drop_first)
            r = await c.get("https://crt.sh/?q=example.com&output=json")
            assert dropped and r.headers["x-crtsh-route"] == "database"
            assert upstream.count() == 0 and app.service.crtsh._failures == 0

    run(t())


def test_untranslatable_queries_go_to_the_web_api(tmp_path, upstream):
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            await c.get("https://crt.sh/?q=example.com&output=json&match=LIKE")
            assert upstream.count() == 1 and pg.queries == []

    run(t())


def test_a_database_that_never_replies_falls_back_to_the_web_api(tmp_path, upstream, monkeypatch):
    """The timeout has no message: logging it must not break the fallback."""
    monkeypatch.setattr(crtsh_db, "CONNECT_TIMEOUT", 0.3)
    pg = FakePg(mode="silent")

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=example.com&output=json")
            assert r.status_code == 200 and "x-crtsh-route" not in r.headers
            assert upstream.count() == 1
            await app.pool.flush_refusals()
            (event,) = await app.store.refusals(0)
            assert event["kind"] == "connect_error" and "TimeoutError" in event["detail"]

    run(t())


def test_an_unexpected_database_error_falls_back_to_the_web_api(tmp_path, upstream):
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            async def broken(*a):
                raise KeyError("surprise")
            app.service.crtsh.fetch = broken
            r = await c.get("https://crt.sh/?q=example.com&output=json")
            assert r.status_code == 200 and upstream.count() == 1

    run(t())


def test_an_unexpected_error_is_answered_not_hung_up_on(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            async def broken(*a, **k):
                raise KeyError("surprise")
            good, app.pool.request = app.pool.request, broken
            for url in ("https://crt.sh/?q=x&output=json", "https://crt.sh/?q=x&apikey=k"):  # cached, not cacheable
                r = await c.get(url)
                assert r.status_code == 500 and r.headers["x-source-cache"] == "ERROR"
            app.pool.request = good
            assert (await c.get("https://crt.sh/?q=x&output=json")).status_code == 200  # nothing stuck

    run(t())


# -- sourcecache's row-limit extension (domainfinder's database searches) --------------------

def test_a_search_may_ask_for_its_own_row_limit():
    _, sql, params = crtsh_db.translate("/", "O=Acme%20Corp&output=json&exclude=expired&limit=50000")
    assert params == ["Acme Corp"] and "LIMIT 50000" in sql and "LIMIT 10000" not in sql
    for bad in ("0", "abc", "100001", "-5"):
        assert crtsh_db.translate("/", f"O=Acme&output=json&limit={bad}") is None
    assert crtsh_db.translate("/", "d=42&limit=5") is None  # certificates have no rows to limit
    assert crtsh_db.without_limit("O=Acme&output=json&limit=50000") == "O=Acme&output=json"


def test_a_cut_off_answer_keeps_what_earlier_ones_saw():
    rows = json.loads(API_JSON)
    assert crtsh_db.truncated(API_JSON, 3) and not crtsh_db.truncated(API_JSON, 4)  # result_count 1 + 2
    earlier = json.dumps([
        {"name_value": "old.example.com", "common_name": "old.example.com", "not_after": "2027-01-01T00:00:00", "id": 9},
        {"name_value": "gone.example.com", "common_name": "gone.example.com", "not_after": "2020-01-01T00:00:00", "id": 8},
        rows[0],  # also in the new answer: not twice
    ]).encode()
    now = 1_800_000_000  # 2027-01-15: old.example.com has expired by then too
    merged = json.loads(crtsh_db.merge_earlier(API_JSON, earlier, current_only=False, now=now))
    assert [r["id"] for r in merged] == [27209383802, 1234, 9, 8]
    merged = json.loads(crtsh_db.merge_earlier(API_JSON, earlier, current_only=True, now=1_790_000_000))
    assert [r["id"] for r in merged] == [27209383802, 1234, 9]


def test_a_search_with_its_own_limit_never_stores_the_web_apis_cut_off_answer(tmp_path, upstream):
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            url = "https://crt.sh/?O=Acme&output=json&exclude=expired&limit=50000"
            r = await c.get(url)
            assert r.content == API_JSON and r.headers["x-crtsh-route"] == "database"
            assert "LIMIT 50000" in pg.queries[-1][0]
            # the database fails, and the stored answer has expired: it stands in, with what the web API adds
            await app.store._run(lambda: app.store._conn().execute(
                "UPDATE cache_entry SET expires_at = expires_at - 4 * 86400, fetched_at = fetched_at - 4 * 86400"))
            pg.mode = "error"
            r = await c.get(url)
            assert r.headers["x-crtsh-route"] == "database (earlier answer) + web"
            got = json.loads(r.content)
            assert [x.get("id") for x in got[:2]] == [27209383802, 1234] and len(got) == 3
            assert upstream.count("limit") == 0  # the web API never sees sourcecache's extension
            # no earlier answer: the web API's (cut off at 10,000), marked, and not stored
            other = "https://crt.sh/?O=Other&output=json&limit=50000"
            r = await c.get(other)
            assert r.headers["x-crtsh-route"] == "web"
            await c.get(other)
            assert upstream.count("O=Other") == 2

    run(t())


def test_a_search_with_its_own_limit_waits_out_a_full_pooler_and_a_pause(tmp_path, upstream, monkeypatch):
    """b18 (Dec 17-18): the pooler was full 234 times and the database paused 109 times; domainfinder's
    searches went to the web API, which failed for large organisations. A patient search does neither."""
    monkeypatch.setattr(crtsh_db, "FULL_RETRY_PAUSES", (0.05, 0.05, 0.05, 0.05))
    pg = FakePg(mode="full:3")

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            app.service.crtsh.paused_until = __import__("time").monotonic() + 600  # paused after failures
            r = await c.get("https://crt.sh/?O=Big%20Corp&output=json&limit=50000")
            assert r.status_code == 200 and r.headers["x-crtsh-route"] == "database" and r.content == API_JSON
            assert upstream.count() == 0 and app.service.crtsh._failures == 0  # a full pooler is not a fault here
            # an ordinary search still takes the web API while the database is paused
            await c.get("https://crt.sh/?q=example.com&output=json")
            assert upstream.count() == 1

    run(t())


def test_an_ordinary_search_takes_the_web_api_when_the_pooler_stays_full_without_pausing(tmp_path, upstream):
    """Dec 21-22 night: 63 ordinary searches found the pooler full twice; each counted as a database
    failure, so the database paused and 82 more searches went to the web API. Busy is not broken."""
    pg = FakePg(mode="full:6")

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            for q in ("a.example", "b.example", "c.example"):
                r = await c.get(f"https://crt.sh/?q={q}&output=json")
                assert r.status_code == 200 and r.headers.get("x-crtsh-route") != "database"
            assert upstream.count() == 3 and app.service.crtsh._failures == 0 and app.service.crtsh.paused_until == 0
            r = await c.get("https://crt.sh/?q=d.example&output=json")  # the pooler has room again
            assert r.headers["x-crtsh-route"] == "database"

    run(t())


def test_a_large_search_crtsh_cancels_is_asked_again_at_the_web_apis_limit(tmp_path, upstream):
    """crt.sh cancels some 50,000-row searches (its statement timeout): the 10,000-row search, still from
    the database, is far lighter; marked as cut there."""
    pg = FakePg(mode="slow_large")

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            r = await c.get("https://crt.sh/?O=Big%20Corp&output=json&limit=50000")
            assert r.status_code == 200 and r.content == API_JSON
            assert r.headers["x-crtsh-route"] == "database (limit 10000)" and r.headers["x-crtsh-limit"] == "10000"
            assert "LIMIT 50000" in pg.queries[0][0] and "LIMIT 10000" in pg.queries[-1][0]
            assert upstream.count() == 0

    run(t())


# -- sourcecache's window extension (searches too big for any row limit, split by the tool) ------

def test_a_search_may_ask_for_a_window():
    _, sql, params = crtsh_db.translate(
        "/", "O=Acme&output=json&limit=50000&not_after_from=2024-01-01&not_after_to=2025-01-01&id_from=10&id_to=99")
    assert params == ["Acme"] and "LIMIT 50000" in sql
    assert "coalesce(x509_notAfter(cai.CERTIFICATE), 'infinity'::timestamp) >= '2024-01-01'::timestamp" in sql
    assert "coalesce(x509_notAfter(cai.CERTIFICATE), 'infinity'::timestamp) < '2025-01-01'::timestamp" in sql
    assert "cai.CERTIFICATE_ID >= 10" in sql and "cai.CERTIFICATE_ID < 99" in sql
    for bad in ("not_after_from=2024-13-01", "not_after_from=2024-1-1", "not_after_to=x",
                "id_from=-1", "id_to=1e5", "id_from=1&id_from=2", "not_after_from=2024-01-01';--"):
        assert crtsh_db.translate("/", f"O=Acme&output=json&{bad}") is None, bad
    assert crtsh_db.database_only("O=Acme&output=json&id_from=5")
    assert not crtsh_db.database_only("O=Acme&output=json")
    assert crtsh_db.without_limit("O=Acme&output=json&limit=5&not_after_from=2024-01-01&id_to=9") == "O=Acme&output=json"
    w = {"not_after_from": "2025-01-01", "not_after_to": "2026-01-01", "id_from": "100"}
    rows = json.loads(API_JSON)  # ids 27209383802 (expires 2026-12-30) and 1234 (2025-04-02)
    assert [crtsh_db.in_window(r, w) for r in rows] == [False, True]
    assert [crtsh_db.in_window(r, {"id_from": "2000"}) for r in rows] == [True, False]


def test_a_windowed_search_is_asked_of_the_database_and_the_web_answer_filtered(tmp_path, upstream):
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            url = "https://crt.sh/?O=Acme&output=json&limit=50000&not_after_from=2024-01-01&not_after_to=2025-01-01"
            r = await c.get(url)
            assert r.headers["x-crtsh-route"] == "database"
            assert "'2024-01-01'::timestamp" in pg.queries[-1][0]
            assert (await c.get(url)).headers["x-source-cache"] == "HIT; source=crtsh"
            # another window is another search; with the database down, the web API's rows, filtered, not stored
            pg.mode = "error"
            other = "https://crt.sh/?O=Acme&output=json&not_after_from=2025-01-01"
            r = await c.get(other)
            assert r.headers["x-crtsh-route"] == "web (filtered to the window)" and json.loads(r.content) == []
            assert upstream.count("not_after") == 0  # the web API never sees the window
            await c.get(other)
            assert upstream.count("O=Acme") == 2

    run(t())


def test_a_window_from_a_cut_off_web_answer_says_it_is_cut_off(tmp_path, upstream):
    """The web API stops at 10,000 rows of the whole search: few or none of the window's rows may be
    among them, which must not look like a window without certificates."""
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            pg.mode = "error"
            url = "https://crt.sh/?O=Acme&output=json&limit=50000&not_after_from="
            old = {"not_after": "2020-06-01T00:00:00", "result_count": 1}
            upstream.crtsh_rows = [{**old, "id": n} for n in range(9998)] + [
                {"not_after": "2025-06-01T00:00:00", "result_count": 1, "id": 9998 + n} for n in range(2)]
            r = await c.get(url + "2026-01-01")
            assert json.loads(r.content) == [] and r.headers["x-crtsh-limit"] == "0"
            r = await c.get(url + "2025-01-01")
            assert len(json.loads(r.content)) == 2 and r.headers["x-crtsh-limit"] == "2"
            assert crtsh_db.truncated(r.content, int(r.headers["x-crtsh-limit"]))
            upstream.crtsh_rows = upstream.crtsh_rows[-50:]  # the whole search fits: nothing is missing
            r = await c.get(url + "2026-01-01")
            assert json.loads(r.content) == [] and "x-crtsh-limit" not in r.headers

    run(t())


def test_a_window_on_the_json_address_and_a_malformed_window_are_never_stored_unfiltered(tmp_path, upstream):
    """crt.sh ignores the window, so /json?...&not_after_from= stored every year's rows as that window's."""
    pg = FakePg()

    async def t():
        async with running(tmp_path, upstream, extra=_db_config(upstream, pg)) as (app, c, *_):
            r = await c.get("https://crt.sh/json?O=Acme&not_after_from=2024-01-01&not_after_to=2025-01-01")
            assert r.headers["x-crtsh-route"] == "database"
            assert "'2024-01-01'::timestamp" in pg.queries[-1][0]
            bad = "https://crt.sh/?O=Acme&output=json&not_after_from=2025-1-1"
            for n in (1, 2):
                assert (await c.get(bad)).headers["x-crtsh-route"] == "web"
                assert upstream.count("O=Acme") == n  # asked again: not stored
            assert upstream.count("not_after") == 0

    run(t())


def test_a_common_name_search_is_answered_from_a_stored_wider_one(tmp_path, upstream):
    """Hypermass asks ?CN=, domainfinder ?q= with a row limit: the second tool must not ask crt.sh again."""
    rows = [dict(zip(COLUMNS, r)) for r in ROWS]
    rows[0]["not_after"], rows[1]["not_after"] = "2099-01-01T00:00:00", "2025-04-02T03:04:04"
    other = {**rows[0], "id": 7, "common_name": "elsewhere.test", "name_value": "example.com\nelsewhere.test"}
    cn = "https://crt.sh/?CN=example.com&output=json&exclude=expired"

    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            r = await c.get(cn)
            assert r.headers["x-source-cache"].startswith("MISS")  # nothing wider is stored: asked
            await app.service.store.purge(source="crtsh")
            from sourcecache import keys
            from sourcecache.store import Entry
            import time
            q = keys.normalize("https", "crt.sh", 443, "/", "q=%.example.com&output=json&exclude=expired&limit=50000")
            await app.service.store.put(Entry(
                key=keys.http_key(q), source="crtsh", host="crt.sh", request="GET " + q, status=200,
                headers=[("Content-Type", "application/json")], body=json.dumps([*rows, other]).encode(),
                fetched_at=time.time(), expires_at=time.time() + 600))
            n = upstream.count("")
            r = await c.get(cn)
            assert r.headers["x-source-cache"].startswith("HIT") and upstream.count("") == n
            assert [(x["id"], x["name_value"]) for x in r.json()] == [(rows[0]["id"], "*.example.com")]  # valid, by its CN
            assert "common_name" not in r.json()[0]
            r = await c.get(cn, headers={"X-Source-Cache-Fresh-After": str(time.time() + 1)})
            assert not r.headers["x-source-cache"].startswith("HIT")  # fresh data asked for: crt.sh is asked

    run(t())
