"""End to end: tools' requests through the proxy, the TLS listener and WHOIS listeners."""

import asyncio
import contextlib
import json
import ssl
import time

import dns.message
import httpx
import pytest

from sourcecache import certs, config
from sourcecache.app import App

from .conftest import free_port

LOOPS = ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
FAST = {"concurrency": 4, "interval": 0}


@contextlib.asynccontextmanager
async def running(tmp_path, upstream, whois=None, extra=None):
    if not (tmp_path / "ca.pem").exists():  # a second start in the same directory reuses it
        certs.create_ca(tmp_path / "ca.pem", tmp_path / "ca.key")
    ports = {"proxy": free_port(), "admin": free_port(), "tls": free_port(), "whois": free_port(), "web": free_port()}
    base = f"http://127.0.0.1:{upstream.port}"
    raw = {
        "listen": {"proxy": f"127.0.0.1:{ports['proxy']}", "admin": f"127.0.0.1:{ports['admin']}",
                   "tls": f"127.0.0.1:{ports['tls']}", "web": f"127.0.0.1:{ports['web']}"},
        "ca": {"cert": "ca.pem", "key": "ca.key"},
        "database": {"path": "cache.sqlite"},
        "outbound": {"interfaces": [{"name": f"lo{i}", "address": a} for i, a in enumerate(LOOPS)],
                     "public_ip_check": {"url": None}, "read_timeout": "5s"},
        # crt.sh's database route has its own tests (test_crtsh_db.py); here crt.sh is its web API
        "sources": [{"name": n, "limits": FAST, **({"crtsh_database": False} if n == "crtsh" else {})}
                    for n in ("crtsh", "rdap_domain", "doh", "sitedossier")],
        "upstream_override": {h: base for h in ("crt.sh", "rdap.org", "dns.google", "www.sitedossier.com",
                                                "site.test", "www.site.test")},
    }
    if whois is not None:
        raw["whois"] = {"listeners": [{"listen": f"127.0.0.1:{ports['whois']}", "server": "whois.test"}],
                        "limits": FAST, "timeout": "5s"}
        raw["upstream_override"]["whois.test"] = f"127.0.0.1:{whois.server_address[1]}"
    for k, v in (extra or {}).items():
        raw[k] = v
    cfg = config.parse(raw, base_dir=tmp_path)
    app = App(cfg, check_public_ips=False)
    await app.start()
    ctx = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
    client = httpx.AsyncClient(proxy=f"http://127.0.0.1:{ports['proxy']}", verify=ctx, timeout=10)
    try:
        yield app, client, ports, ctx
    finally:
        await client.aclose()
        await app.stop()


async def sql(app, query, one=False):
    """Query the cache database on the store's own thread."""
    def q():
        cur = app.store._conn().execute(query)
        return cur.fetchone() if one else cur.fetchall()
    return await app.store._run(q)


def run(coro):
    return asyncio.run(coro)


def test_second_request_is_a_hit_and_query_order_is_ignored(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            r1 = await c.get("https://crt.sh/?q=%25.example.com&output=json&exclude=expired")
            r2 = await c.get("https://crt.sh/?exclude=expired&q=%25.example.com&output=json")
            assert r1.status_code == r2.status_code == 200
            assert r1.headers["x-source-cache"].startswith("MISS")
            assert r2.headers["x-source-cache"] == "HIT; source=crtsh"
            assert r1.json() == r2.json()
            assert upstream.count("example.com") == 1
            stats = await app.service.stats()
            assert stats["sources"]["crtsh"]["hits"] == 1 and stats["sources"]["crtsh"]["upstream_saved"] == 1

    run(t())


def test_identical_requests_in_flight_share_one_fetch(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            rs = await asyncio.gather(*(c.get("https://crt.sh/?q=shared&output=json&slow=0.5") for _ in range(5)))
            assert all(r.status_code == 200 for r in rs)
            assert upstream.count("shared") == 1
            states = sorted(r.headers["x-source-cache"].split(";")[0] for r in rs)
            assert states == ["MISS", "SHARED", "SHARED", "SHARED", "SHARED"]

    run(t())


def test_load_is_spread_across_every_interface(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            await asyncio.gather(*(c.get(f"https://crt.sh/?q=spread{i}&output=json") for i in range(9)))
            assert upstream.addresses("spread") == {a: 3 for a in LOOPS}

    run(t())


def test_rate_limited_interface_fails_over_and_rests(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            # the upstream refuses 127.0.0.1 only
            for i in range(4):
                r = await c.get(f"https://crt.sh/?q=rl{i}&output=json&ratelimit_from=127.0.0.1")
                assert r.status_code == 200, r.text
            seen = upstream.addresses("rl")
            assert seen["127.0.0.1"] == 1  # asked once, then rested for Retry-After
            assert seen["127.0.0.2"] + seen["127.0.0.3"] == 4
            stats = app.pool.stats()
            assert "crt.sh" in stats["resting"] and "lo0" in stats["resting"]["crt.sh"]

    run(t())


def test_every_interface_rate_limited_returns_429(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra={"outbound": {
                "interfaces": [{"name": "lo0", "address": "127.0.0.1"}], "public_ip_check": {"url": None}}}) \
                as (app, c, *_):
            r = await c.get("https://crt.sh/?q=all&output=json&ratelimit_from=127.0.0.1")
            assert r.status_code == 429
            r = await c.get("https://crt.sh/?q=all2&output=json")
            assert r.status_code == 429 and int(r.headers["retry-after"]) > 0  # resting, not asked again
            assert upstream.count("all2") == 0

    run(t())


def test_answers_expire_and_are_pruned(tmp_path, upstream):
    async def t():
        extra = {"cache": {"min_ttl": "0s", "stale_for": "0s"}, "dns": {"stale_for": "0s"}, "web": {"stale_for": "0s"}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            url = "https://crt.sh/?q=short&output=json&maxage=1"
            await c.get(url)
            assert (await c.get(url)).headers["x-source-cache"].startswith("HIT")
            await asyncio.sleep(1.2)
            r = await c.get(url)  # the answer said max-age=1: never served after that
            assert r.headers["x-source-cache"].startswith("MISS")
            assert upstream.count("short") == 2
            await asyncio.sleep(1.2)
            assert await app.service.prune() == 1
            assert "crtsh" not in await app.store.stats()

    run(t())



def test_an_expired_answer_stands_in_when_the_lookup_fails(tmp_path, upstream):
    """Kept for cache.stale_for after expiry; given (marked STALE) only when the source fails or refuses."""
    async def t():
        extra = {"cache": {"min_ttl": "0s", "stale_for": "1h"}, "dns": {"stale_for": "0s"},
                 "outbound": {"interfaces": [{"name": "lo0", "address": "127.0.0.1"}], "public_ip_check": {"url": None}}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            url = "https://crt.sh/?q=gone&output=json&maxage=1"
            first = await c.get(url)
            await asyncio.sleep(1.2)
            assert await app.service.prune() == 0  # expired, but kept to stand in
            latest = await c.get(url)  # the source answers: a fresh answer, not the old one
            assert latest.headers["x-source-cache"].startswith("MISS") and upstream.count("q=gone") == 2
            assert latest.content != first.content
            await asyncio.sleep(1.2)
            r = await c.get(url + "&ratelimit_from=127.0.0.1")  # a different request: no copy to give
            assert r.status_code == 429
            r = await c.get(url)  # the source now rests (Retry-After 30): the expired copy stands in
            assert upstream.count("q=gone") == 3  # (the third was the refused one)
            assert r.status_code == 200 and r.headers["x-source-cache"].startswith("STALE")
            assert r.content == latest.content and int(r.headers["age"]) >= 1 and "110" in r.headers["warning"]
            assert (await app.service.stats())["sources"]["crtsh"]["stale"] == 1

    run(t())


def test_an_html_404_from_an_rdap_server_does_not_hide_the_kept_answer(tmp_path, upstream):
    """24 December 2026: rdap.nic.net.ng gave its web server's 404 page for every .ng domain, and two runs lost the
    registrant they had read days before. RDAP's own 404 (not registered) still replaces the old answer."""
    async def t():
        extra = {"cache": {"min_ttl": "0s", "stale_for": "1h"}, "dns": {"stale_for": "0s"},
                 "sources": [{"name": "rdap_domain", "ttl": "1s"}]}
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            url = "https://rdap.org/domain/held.test"
            first = await c.get(url)
            assert first.status_code == 200
            await asyncio.sleep(1.2)
            upstream.broken_paths = {"/domain/held.test", "/domain/new.test"}
            r = await c.get(url)
            assert r.status_code == 200 and r.headers["x-source-cache"].startswith("STALE")
            assert r.content == first.content
            r = await c.get("https://rdap.org/domain/new.test")  # nothing kept: passed on, not stored
            assert r.status_code == 404 and r.headers["x-source-cache"].startswith("MISS")
            r = await c.get("https://rdap.org/domain/missing.test")
            assert r.status_code == 404 and r.headers["x-source-cache"].startswith("MISS")

    run(t())


def test_ttl_never_exceeds_source_ttl_or_30_days(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            await c.get("https://crt.sh/?q=long&output=json&maxage=99999999")
            rows = await sql(app, "SELECT expires_at - fetched_at FROM cache_entry")
            assert abs(rows[0][0] - 3 * 86400) < 1  # crtsh ttl 3d wins over the answer's 3 years

    run(t())


def test_error_pages_and_credentials_are_not_cached(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            for _ in range(2):
                assert (await c.get("https://crt.sh/?q=bad&output=json&html=1")).status_code == 200
            assert upstream.count("bad") == 2
            for _ in range(2):
                r = await c.get("https://crt.sh/?q=keyed&output=json", headers={"Authorization": "Bearer s3cret"})
                assert r.headers["x-source-cache"] == "BYPASS"
            assert upstream.count("keyed") == 2
            rows = await sql(app, "SELECT request, headers FROM cache_entry", False)
            assert not any("s3cret" in r[0] + r[1] for r in rows)
            stats = await app.service.stats()
            assert stats["sources"]["crtsh"]["not_stored"] == {"HTML error page": 2}

    run(t())


def test_fetch_completes_after_the_tool_gives_up(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            with pytest.raises(httpx.ReadTimeout):
                await c.get("https://crt.sh/?q=giveup&output=json&slow=0.8", timeout=0.3)
            await asyncio.sleep(1.0)
            r = await c.get("https://crt.sh/?q=giveup&output=json&slow=0.8")
            assert r.headers["x-source-cache"].startswith("HIT")
            assert upstream.count("giveup") == 1

    run(t())


def test_rdap_not_found_is_cached_briefly(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            for _ in range(2):
                r = await c.get("https://rdap.org/domain/missing.test")
                assert r.status_code == 404
            assert upstream.count("missing.test") == 1
            row = await sql(app, "SELECT negative, expires_at - fetched_at FROM cache_entry", True)
            assert row[0] == 1 and abs(row[1] - 3600) < 1

    run(t())


def test_gzip_answers_are_stored_decoded(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            r1 = await c.get("https://crt.sh/?q=gz&output=json&gzip=1")
            r2 = await c.get("https://crt.sh/?q=gz&output=json&gzip=1")
            assert r1.json() == r2.json() and "content-encoding" not in r2.headers

    run(t())


def test_min_ttl_floors_a_short_upstream_max_age(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):  # default cache.min_ttl: 1d
            url = "https://crt.sh/?q=floor&output=json&maxage=1"
            await c.get(url)
            await asyncio.sleep(1.2)
            assert (await c.get(url)).headers["x-source-cache"].startswith("HIT")
            assert upstream.count("floor") == 1
            rows = await sql(app, "SELECT expires_at - fetched_at FROM cache_entry")
            assert abs(rows[0][0] - 86400) < 1  # max-age=1 floored to 1d, below crtsh's 3d

    run(t())


def test_doh_post_is_cached_and_answers_carry_the_callers_id(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra={"cache": {"min_ttl": "0s"}}) as (app, c, *_):
            ids = []
            for qid in (1111, 2222):
                q = dns.message.make_query("example.com", "A")
                q.id = qid
                r = await c.post("https://dns.google/dns-query", content=q.to_wire(),
                                 headers={"content-type": "application/dns-message"})
                ids.append(dns.message.from_wire(r.content).id)
            assert ids == [1111, 2222]
            assert upstream.count("/dns-query") == 1
            row = await sql(app, "SELECT expires_at - fetched_at FROM cache_entry", True)
            assert abs(row[0] - 300) < 1  # the record's TTL, not the source's 1d

    run(t())


def test_plain_http_to_other_hosts_is_never_relayed(tmp_path, upstream):
    """A target's website: no request leaves, and no made-up answer that would look like a live site."""
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            with pytest.raises(httpx.TransportError):
                await c.get(f"http://127.0.0.1:{upstream.port}/target-page")
            assert not upstream.addresses("target-page")
            assert (await app.service.stats())["sources"]["(refused)"]["requests"] == 1

    run(t())


def test_quota_message_moves_the_request_to_another_interface(tmp_path, upstream):
    """A 200 that says "quota spent" (HackerTarget) rests that interface, like a 429."""
    base = f"http://127.0.0.1:{upstream.port}"
    extra = {"sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": False,
                          "rate_limit_body": ["(?i)api count exceeded"], "rate_limit_cooldown": "1h"}],
             "upstream_override": {"crt.sh": base}}

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            url = "https://crt.sh/?q=quota&output=json&quota_from=127.0.0.1,127.0.0.2"
            r = await c.get(url)
            assert r.status_code == 200 and r.json()[0]["n"] >= 1  # answered from 127.0.0.3
            assert (await c.get(url)).headers["x-source-cache"].startswith("HIT")
            st = await app.service.stats()
            assert {i["name"]: i["rate_limited"] for i in st["interfaces"]} == {"lo0": 1, "lo1": 1, "lo2": 0}
            assert st["resting"]["crt.sh"].keys() == {"lo0", "lo1"}
            assert min(st["resting"]["crt.sh"].values()) > 3000  # the source's 1h, not the 60s default
            # every interface spent: the tool gets the quota message, and it is not cached
            r = await c.get("https://crt.sh/?q=q2&output=json&quota_from=127.0.0.1,127.0.0.2,127.0.0.3")
            assert b"API count exceeded" in r.content and r.headers["x-source-cache"].startswith("MISS")

    run(t())


def _rotating(upstream, **source):
    base = f"http://127.0.0.1:{upstream.port}"
    return {"sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": False, **source}],
            "upstream_override": {"crt.sh": base}}


def test_403_moves_to_another_interface_where_configured(tmp_path, upstream):
    extra = _rotating(upstream, rate_limit_status=[403], rate_limit_cooldown="1h")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=blocked&output=json&forbid_from=127.0.0.1,127.0.0.2")
            assert r.status_code == 200 and r.json()[0]["n"] >= 1
            st = await app.service.stats()
            assert st["rotation"]["crt.sh"] == {"refusals": 2, "rescued": 1}
            assert set(st["resting"]["crt.sh"]) == {"lo0", "lo1"}
            # a later request skips the resting interfaces and is answered by the third
            await c.get("https://crt.sh/?q=later&output=json")
            assert (await app.service.stats())["rotation"]["crt.sh"]["rescued_later"] == 1
            # blocked on every interface: the 403 goes back, uncached; then nothing is sent at all
            r = await c.get("https://crt.sh/?q=b2&output=json&forbid_from=127.0.0.1,127.0.0.2,127.0.0.3")
            assert r.status_code == 403 and r.headers["x-source-cache"].startswith("MISS")
            r = await c.get("https://crt.sh/?q=b3&output=json")
            assert r.status_code == 429 and b"rate-limited" in r.content
            rot = (await app.service.stats())["rotation"]["crt.sh"]
            assert rot["refused_everywhere"] == 1 and rot["all_resting"] == 1

    run(t())


def test_403_is_an_answer_where_not_configured(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra=_rotating(upstream)) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=blocked&output=json&forbid_from=127.0.0.1,127.0.0.2,127.0.0.3")
            assert r.status_code == 403
            assert upstream.count("blocked") == 1  # asked once, not on every interface

    run(t())


def test_home_page_redirect_moves_to_another_interface(tmp_path, upstream):
    extra = _rotating(upstream, rate_limit_home_redirect=True, rate_limit_cooldown="1h")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            r = await c.get("https://crt.sh/subdomains/1/x?output=json&home_from=127.0.0.1")
            assert r.status_code == 200
            assert (await app.service.stats())["rotation"]["crt.sh"]["rescued"] == 1

    run(t())


def test_a_home_page_redirect_is_not_counted_as_a_rescue(tmp_path, upstream):
    extra = _rotating(upstream, rate_limit_status=[403], rate_limit_cooldown="1h")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            await c.get("https://crt.sh/?q=a&output=json&forbid_from=127.0.0.1")  # lo0 rests
            await c.get("https://crt.sh/sub/1/x?output=json&home_from=127.0.0.2,127.0.0.3")  # site "down"
            rot = (await app.service.stats())["rotation"]["crt.sh"]
            assert rot.get("rescued_later", 0) == 0

    run(t())


def test_rests_survive_a_restart(tmp_path, upstream):
    extra = _rotating(upstream, rate_limit_status=[403], rate_limit_cooldown="1h")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            await c.get("https://crt.sh/?q=r1&output=json&forbid_from=127.0.0.1")
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):  # same database, new process state
            assert set((await app.service.stats())["resting"].get("crt.sh", {})) == {"lo0"}
            await c.get("https://crt.sh/?q=r2&output=json")
            assert "127.0.0.1" not in upstream.addresses("q=r2")  # lo0 still rests

    run(t())


def test_plain_http_sources(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            for _ in range(2):
                r = await c.get("http://www.sitedossier.com/parentdomain/example.com/1")
                assert r.status_code == 200
            assert upstream.count("parentdomain") == 1

    run(t())


def test_connections_to_other_hosts_are_refused(tmp_path, upstream):
    reached = []

    async def t():
        srv = await asyncio.start_server(lambda r, w: (reached.append(1), w.close()), "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        async with running(tmp_path, upstream) as (app, c, *_):
            with pytest.raises(httpx.ProxyError):
                await c.get(f"https://127.0.0.1:{port}/")
            assert (await c.get("https://crt.sh/?q=still&output=json")).status_code == 200  # sources still work
        srv.close()

    run(t())
    assert reached == []


def test_a_website_on_an_rdap_like_name_is_refused(tmp_path, upstream):
    """Only a pattern matches rdap.target.test, so only RDAP paths are a source there."""
    extra = {"upstream_override": {"rdap.target.test": f"http://127.0.0.1:{upstream.port}"}}

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            for scheme in ("https", "http"):
                with pytest.raises(httpx.TransportError):
                    await c.get(f"{scheme}://rdap.target.test/about-us")
            assert not upstream.addresses("about-us")

    run(t())


def test_tls_listener_for_hostname_overrides(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, ctx):
            for _ in range(2):
                r, w = await asyncio.open_connection("127.0.0.1", ports["tls"], ssl=ctx, server_hostname="crt.sh")
                w.write(b"GET /?q=viatls&output=json HTTP/1.1\r\nHost: crt.sh\r\nConnection: close\r\n\r\n")
                data = await r.read()
                w.close()
                assert data.startswith(b"HTTP/1.1 200")
            assert b"HIT" in data
            assert upstream.count("viatls") == 1

    run(t())


def test_whois_listener(tmp_path, upstream, whois_upstream):
    async def ask(port, q):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(q.encode() + b"\r\n")
        data = await r.read()
        w.close()
        return data

    async def t():
        async with running(tmp_path, upstream, whois=whois_upstream) as (app, c, ports, _):
            a1 = await ask(ports["whois"], "example.com")
            a2 = await ask(ports["whois"], "EXAMPLE.COM")
            assert a1 == a2 and b"Domain Name: EXAMPLE.COM" in a1
            assert len(whois_upstream.log) == 1
            # rate-limit text from 127.0.0.1 moves the query to another interface; never stored
            ans = await ask(ports["whois"], "limited")
            assert b"Domain Name: LIMITED" in ans
            assert [c for c, d in whois_upstream.log if d.strip() == b"limited"][-1] != "127.0.0.1"
            neg = await ask(ports["whois"], "nomatch.test")
            assert b"No match" in neg
            row = await sql(app, "SELECT negative, expires_at - fetched_at FROM cache_entry WHERE request LIKE '%nomatch%'", True)
            assert row[0] == 1 and abs(row[1] - 3600) < 1

    run(t())



def test_a_bulk_whois_question_gets_its_closing_line_break(tmp_path, upstream):
    """Hypermass sends "begin\\nIP\\nend" and nothing after it: bgp.tools then waits five seconds before it answers."""
    got = []

    async def bulk(r, w):
        got.append(await r.readuntil(b"end\n"))  # like bgp.tools, no answer before the line is complete
        w.write(b"64500 | 192.0.2.7 | 192.0.2.0/24 | ZZ | none | 2020-01-01 | TEST\n")
        await w.drain()
        w.close()

    async def go():
        srv = await asyncio.start_server(bulk, "127.0.0.1", 0)
        extra = {"upstream_override": {"whois.bulk.test": f"127.0.0.1:{srv.sockets[0].getsockname()[1]}"},
                 "whois": {"limits": FAST, "timeout": "3s"}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, ports, _):
            for q in (b"begin\n192.0.2.7\nend", b"begin\n192.0.2.8\nend\n"):
                r, w = await asyncio.open_connection("127.0.0.1", ports["proxy"])
                w.write(b"CONNECT whois.bulk.test:43 HTTP/1.1\r\n\r\n")
                await r.readuntil(b"\r\n\r\n")
                w.write(q)
                assert b"192.0.2.0/24" in await asyncio.wait_for(r.read(), 10)
                w.close()
        srv.close()
        assert got == [b"begin\n192.0.2.7\nend\n", b"begin\n192.0.2.8\nend\n"]

    run(go())


def test_an_expired_whois_answer_stands_in_when_the_server_fails(tmp_path, upstream, whois_upstream):
    async def ask(port, q):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(q.encode() + b"\r\n")
        data = await r.read()
        w.close()
        return data

    async def t():
        async with running(tmp_path, upstream, whois=whois_upstream) as (app, c, ports, _):
            app.config.whois_ttl = 1.0
            first = await ask(ports["whois"], "example.com")
            assert b"Domain Name: EXAMPLE.COM" in first
            await asyncio.sleep(1.2)
            whois_upstream.down = True
            assert await ask(ports["whois"], "example.com") == first  # the expired answer beats none
            assert await ask(ports["whois"], "other.com") == b""  # nothing to stand in: no made-up answer
            st = (await app.service.stats())["sources"]["whois"]
            assert st["stale"] == 1 and len(whois_upstream.log) == 3

    run(t())

def test_whois_through_the_proxy_port(tmp_path, upstream, whois_upstream):
    """CONNECT <server>:43 needs no listener; a server that cannot be asked gives no made-up answer."""
    async def ask(port, server, q):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"CONNECT {server}:43 HTTP/1.1\r\nHost: {server}:43\r\n\r\n".encode())
        assert (await r.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200")
        w.write(q.encode() + b"\r\n")
        data = await r.read()
        w.close()
        return data

    async def t():
        extra = {"upstream_override": {"whois.other.test": f"127.0.0.1:{whois_upstream.server_address[1]}",
                                       "whois.down.test": f"127.0.0.1:{free_port()}"},
                 "whois": {"limits": FAST, "timeout": "5s"},
                 "outbound": {"interfaces": [{"name": f"lo{i}", "address": f"127.0.0.{i + 1}"} for i in range(5)],
                              "public_ip_check": {"url": None}}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, ports, _):
            for _ in range(2):
                assert b"Domain Name: EXAMPLE.COM" in await ask(ports["proxy"], "whois.other.test", "example.com")
            assert len(whois_upstream.log) == 1
            assert await ask(ports["proxy"], "whois.down.test", "example.com") == b""
            await app.pool.flush_refusals()
            assert sum(e["host"] == "whois.down.test" for e in await app.store.refusals(0)) == 3  # not all five
            for _ in range(2):  # a name that does not exist: no interface is tried a second time, nor counted
                assert await ask(ports["proxy"], "whois.no-such-host.invalid", "example.com") == b""
            await app.pool.flush_refusals()
            assert not [e for e in await app.store.refusals(0) if e["host"] == "whois.no-such-host.invalid"]
            assert app.service.m("whois").upstream == 1 + 3 + 1  # the second question about it went nowhere

    run(t())


def test_whois_server_names_are_checked(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, _):
            r, w = await asyncio.open_connection("127.0.0.1", ports["proxy"])
            w.write(b"CONNECT status::43 HTTP/1.1\r\nHost: x\r\n\r\n")
            assert (await r.read()).startswith(b"HTTP/1.1 400")
            w.close()

    run(t())


def test_a_stalled_request_is_sent_again_from_another_interface(tmp_path, upstream):
    extra = {"sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": False, "stall": "300ms"}]}

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            began = time.monotonic()
            r = await c.get("https://crt.sh/?q=stuck&output=json&slow_from=127.0.0.1&slow_s=3")
            assert r.status_code == 200 and time.monotonic() - began < 2
            r = await c.get("https://crt.sh/?q=slowall&output=json&slow=0.8")  # slow for everyone: the last try waits
            assert r.status_code == 200 and upstream.count("q=slowall") == 3

    run(t())


def test_the_use_log_names_the_tool_and_how_it_was_answered(tmp_path, upstream):
    log = tmp_path / "uses.jsonl"

    async def t():
        import json
        async with running(tmp_path, upstream) as (app, c, ports, ctx):
            app.service.uses._path = log
            async with httpx.AsyncClient() as a:
                d = (await a.get(f"http://127.0.0.1:{ports['admin']}/discover?as=toolone")).json()
                assert d["proxy"] == f"http://toolone@127.0.0.1:{ports['proxy']}"
                assert d["web"] == f"http://toolone@127.0.0.1:{ports['web']}"
                odd = (await a.get(f"http://127.0.0.1:{ports['admin']}/discover?as=a%40b%3Ac")).json()
                assert odd["proxy"] == f"http://127.0.0.1:{ports['proxy']}"  # not a name: left out
            await c.get("https://crt.sh/?q=who&output=json")  # no name: not logged
            assert not log.exists()
            for name in ("toolone", "tooltwo:secret"):
                async with httpx.AsyncClient(proxy=f"http://{name}@127.0.0.1:{ports['proxy']}", verify=ctx) as p:
                    await p.get("https://crt.sh/?q=uses&output=json")
                    r = await p.get("http://www.sitedossier.com/parentdomain/x.test")  # plain HTTP: still cached
                    assert "BYPASS" not in r.headers["x-source-cache"]
            rows = [json.loads(x) for x in log.read_text().splitlines()]
            assert [(x["tool"], x["source"], x["state"]) for x in rows] == [
                ("toolone", "crtsh", "MISS"), ("toolone", "sitedossier", "MISS"),
                ("tooltwo", "crtsh", "HIT"), ("tooltwo", "sitedossier", "HIT")]
            assert rows[0]["key"] == rows[2]["key"] and "secret" not in log.read_text() and "uses&" not in log.read_text()

    run(t())


def test_admin_endpoint(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra={"admin": {"token": "tok"}}) as (app, c, ports, _):
            await c.get("https://crt.sh/?q=adm&output=json")
            a = httpx.AsyncClient(base_url=f"http://127.0.0.1:{ports['admin']}")
            assert (await a.get("/healthz")).text == "ok\n"
            assert (await a.get("/stats")).status_code == 401
            d = (await a.get("/discover")).json()  # no token: tools find the cache with no settings
            assert d["proxy"] == f"http://127.0.0.1:{ports['proxy']}" and d["web"] == f"http://127.0.0.1:{ports['web']}"
            assert d["ca_pem"].startswith("-----BEGIN CERTIFICATE") and "PRIVATE" not in d["ca_pem"]
            assert d["fresh"] == {"header": "X-Source-Cache-Fresh-After", "dns_option": 65432, "dns_option_unit": "ms"}
            h = {"Authorization": "Bearer tok"}
            stats = (await a.get("/stats", headers=h)).json()
            assert stats["sources"]["crtsh"]["stored_entries"] == 1
            assert {i["name"] for i in stats["interfaces"]} == {"lo0", "lo1", "lo2"}
            assert (await a.get("/ca.pem", headers=h)).content.startswith(b"-----BEGIN CERTIFICATE")
            assert (await a.post("/purge", headers=h)).status_code == 400
            assert (await a.post("/purge?source=crtsh", headers=h)).json() == {"deleted": 1}
            assert (await a.post("/prune", headers=h)).json() == {"deleted": 0}
            await a.aclose()

    run(t())


def test_uncached_paths_on_a_cached_host_are_forwarded(tmp_path, upstream):
    async def t():
        extra_override = {"login.microsoftonline.com": f"http://127.0.0.1:{upstream.port}"}
        async with running(tmp_path, upstream) as (app, c, *_):
            app.config.upstream_override.update(extra_override)
            for _ in range(2):
                r = await c.get("https://login.microsoftonline.com/common/discovery/keys")
                assert r.status_code == 200 and r.headers["x-source-cache"] == "BYPASS"
            assert upstream.count("/common/discovery") == 2

    run(t())


def test_only_if_cached_never_goes_upstream(tmp_path, upstream):
    """RFC 9111 only-if-cached: domainfinder's re-runs ask HackerTarget this way, to spend no quota."""
    async def t():
        extra = {"cache": {"min_ttl": "0s", "stale_for": "1h"}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            only = {"Cache-Control": "only-if-cached"}
            r = await c.get("https://crt.sh/?q=never&output=json", headers=only)
            assert r.status_code == 504 and r.headers["x-source-cache"] == "NOT-CACHED" and upstream.count() == 0
            url = "https://crt.sh/?q=kept&output=json&maxage=1"
            first = await c.get(url)
            r = await c.get(url, headers=only)
            assert r.headers["x-source-cache"].startswith("HIT") and r.content == first.content
            await asyncio.sleep(1.2)
            r = await c.get(url, headers=only)  # expired, kept: given, marked, not asked again
            assert r.headers["x-source-cache"].startswith("STALE") and upstream.count("q=kept") == 1

    run(t())


def test_debug_memory_reports_the_tables(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, _):
            async with httpx.AsyncClient() as a:
                r = await a.get(f"http://127.0.0.1:{ports['admin']}/debug/memory")
            d = r.json()
            assert r.status_code == 200 and "tls_contexts" in d["sizes"] and d["rss_kb"] > 0

    run(t())


def test_a_registrars_rdap_server_named_by_a_registry_is_learned_and_kept(tmp_path, upstream):
    extra = {"upstream_override": {h: f"http://127.0.0.1:{upstream.port}"
                                   for h in ("rdap.org", "shop.registrar.test", "crt.sh")}}
    url = "https://shop.registrar.test/rdap/domain/linked.test"

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            with pytest.raises(httpx.TransportError):  # not known yet: refused, as before
                await c.get(url)
            r = await c.get("https://rdap.org/domain/linked.test")  # the registry's answer names it
            assert r.status_code == 200
            r = await c.get(url)
            assert r.status_code == 200 and r.headers["x-source-cache"] == "MISS; source=rdap_registrar"
            assert (await c.get(url)).headers["x-source-cache"] == "HIT; source=rdap_registrar"
            with pytest.raises(httpx.TransportError):  # the registrar's website is still not a source
                await c.get("https://shop.registrar.test/cart")
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):  # kept across a restart
            for _ in range(50):
                if app.config.rdap_bases.has_host("shop.registrar.test"):
                    break
                await asyncio.sleep(0.05)
            r = await c.get(url)
            assert r.headers["x-source-cache"] == "HIT; source=rdap_registrar"

    run(t())


def _paid_extra(upstream):
    base = f"http://127.0.0.1:{upstream.port}"
    names = ("crtsh", "rdap_domain", "doh", "sitedossier", "viewdns", "whoisxml")
    return {"sources": [{"name": n, "limits": FAST, **({"crtsh_database": False} if n == "crtsh" else {})}
                        for n in names],
            "upstream_override": {h: base for h in ("crt.sh", "rdap.org", "api.viewdns.info",
                                                    "reverse-whois.whoisxmlapi.com")}}


def test_a_paid_answer_is_bought_once_and_its_key_never_stored(tmp_path, upstream):
    """Owner, Dec 22: cache paid answers with the keys stripped, so every tool shares one paid answer."""
    async def t():
        async with running(tmp_path, upstream, extra=_paid_extra(upstream)) as (app, c, *_):
            r1 = await c.get("https://api.viewdns.info/reverseip/?host=1.2.3.4&apikey=SECRET1&output=json")
            r2 = await c.get("https://api.viewdns.info/reverseip/?output=json&apikey=SECRET2&host=1.2.3.4")
            assert r1.headers["x-source-cache"] == "MISS; source=viewdns"
            assert r2.headers["x-source-cache"] == "HIT; source=viewdns"
            assert upstream.count("reverseip") == 1 and upstream.count("SECRET1") == 1  # the key went upstream
            url = "https://reverse-whois.whoisxmlapi.com/api/v2"
            q = {"searchType": "current", "mode": "purchase", "advancedSearchTerms": [{"term": "Acme"}]}
            p1 = await c.post(url, json={**q, "apiKey": "SECRET3"})
            p2 = await c.post(url, json={"apiKey": "SECRET4", **q})
            assert p1.headers["x-source-cache"] == "MISS; source=whoisxml"
            assert p2.headers["x-source-cache"] == "HIT; source=whoisxml" and upstream.count("/api/v2") == 1
            rows = await sql(app, "SELECT request, headers, body FROM cache_entry")
            assert rows and not any(b"SECRET" in (str(r[0]) + str(r[1])).encode() for r in rows)

    run(t())


def test_a_tool_can_ask_for_fresh_data(tmp_path, upstream):
    """Owner, Dec 22: after an organization changes, a run asks for every answer fresh, once."""
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            url = "https://crt.sh/?q=fresh.example&output=json"
            await c.get(url)
            assert (await c.get(url)).headers["x-source-cache"].startswith("HIT")
            start = time.time()
            await asyncio.sleep(0.05)
            run_start = {"X-Source-Cache-Fresh-After": str(start + 0.01)}
            r = await c.get(url, headers=run_start)
            assert r.headers["x-source-cache"] == "MISS; source=crtsh" and upstream.count("fresh.example") == 2
            r = await c.get(url, headers=run_start)  # later in the same run: the new copy
            assert r.headers["x-source-cache"].startswith("HIT") and upstream.count("fresh.example") == 2
            assert (await c.get(url)).headers["x-source-cache"].startswith("HIT")  # other tools: ordinary
            r = await c.get(url, headers={"Cache-Control": "no-cache"})
            assert r.headers["x-source-cache"].startswith("MISS") and upstream.count("fresh.example") == 3
            assert not any("fresh-after" in h.lower() for e in upstream.log for h in e)  # not sent upstream
            assert app.service.m("crtsh").refreshed == 2

    run(t())


def test_whois_through_the_proxy_can_be_asked_fresh(tmp_path, upstream, whois_upstream):
    async def ask(port, q, extra_head=""):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"CONNECT whois.other.test:43 HTTP/1.1\r\nHost: whois.other.test:43\r\n{extra_head}\r\n".encode())
        assert (await r.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200")
        w.write(q.encode() + b"\r\n")
        data = await r.read()
        w.close()
        return data

    async def t():
        extra = {"upstream_override": {"whois.other.test": f"127.0.0.1:{whois_upstream.server_address[1]}"},
                 "whois": {"limits": FAST, "timeout": "5s"}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, ports, _):
            for _ in range(2):
                assert b"EXAMPLE.COM" in await ask(ports["proxy"], "example.com")
            assert len(whois_upstream.log) == 1
            now = f"X-Source-Cache-Fresh-After: {time.time()}\r\n"
            assert b"EXAMPLE.COM" in await ask(ports["proxy"], "example.com", now)
            assert len(whois_upstream.log) == 2

    run(t())
