"""The web port: any site's pages, fetched and cached for the tools that read them (not hypermass)."""

import asyncio

import httpx
import pytest

from .test_e2e import running, run


def web_client(ports, ctx):
    return httpx.AsyncClient(proxy=f"http://127.0.0.1:{ports['web']}", verify=ctx, timeout=10)


def test_pages_are_fetched_and_cached_over_http_and_https(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, ctx):
            async with web_client(ports, ctx) as w:
                for scheme in ("http", "https"):
                    url = f"{scheme}://site.test/page-{scheme}?b=2&a=1"
                    first = await w.get(url)
                    assert first.status_code == 200 and first.headers["x-source-cache"] == "MISS; source=web"
                    again = await w.get(url)
                    assert again.headers["x-source-cache"].startswith("HIT") and again.content == first.content
                    assert upstream.count(f"page-{scheme}") == 1
                # the page lives 30 days whatever the site says
                row = await app.store._run(lambda: app.store._conn().execute(
                    "SELECT expires_at - fetched_at FROM cache_entry WHERE source = 'web' LIMIT 1").fetchone())
                assert abs(row[0] - 30 * 86400) < 1
                # the proxy port still answers sources only
                with pytest.raises(httpx.ProxyError):
                    await c.get("https://site.test/page-https")

    run(t())


def test_redirects_are_not_followed_and_home_page_redirects_are_kept(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, ctx):
            async with web_client(ports, ctx) as w:
                url = "http://site.test/old?home_from=127.0.0.1,127.0.0.2,127.0.0.3"
                r = await w.get(url)
                assert r.status_code == 301 and r.headers["location"] == "/"
                assert (await w.get(url)).headers["x-source-cache"].startswith("HIT")  # a site's answer: kept

    run(t())


def test_a_bot_check_is_never_stored_and_a_recent_copy_stands_in(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra={"web": {"ttl": "1s"}}) as (app, c, ports, ctx):
            async with web_client(ports, ctx) as w:
                good = await w.get("http://site.test/page1")
                await asyncio.sleep(1.2)
                upstream.bot_paths.add("/page1")
                r = await w.get("http://site.test/page1")  # a bot check now: the copy from a moment ago
                assert r.status_code == 200 and r.headers["x-source-cache"].startswith("STALE")
                assert r.content == good.content
                assert upstream.count("/page1") == 2  # asked from one address only: never past the check
                upstream.bot_paths.add("/page2")
                r = await w.get("http://site.test/page2")  # no copy: the check's page, not stored
                assert r.status_code == 403 and b"Just a moment" in r.content
                st = (await app.service.stats())["sources"]["web"]
                assert st["stale"] == 1 and st["not_stored"] == {"a bot check's page": 2}

    run(t())


def test_large_pages_are_refused_and_dead_sites_fail_fast(tmp_path, upstream):
    async def t():
        extra = {"web": {"max_body": "1KiB", "connect_timeout": "1s"}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, ports, ctx):
            async with web_client(ports, ctx) as w:
                assert (await w.get("http://site.test/x?big=500")).status_code == 200
                r = await w.get("http://site.test/x?big=5000")
                assert r.status_code == 502 and r.headers["x-source-cache"] == "ERROR"
                r = await w.get("http://dead.invalid/")  # no such site: an error marked as sourcecache's
                assert r.status_code in (502, 504) and r.headers["x-source-cache"] == "ERROR"

    run(t())


def test_a_site_whose_name_does_not_exist_is_asked_once_and_counts_against_no_address(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, ctx):
            async with web_client(ports, ctx) as w:
                r = await w.get("http://no-such-site.invalid/")
                assert r.status_code == 502 and r.headers["x-source-cache"] == "ERROR" and b"no such host" in r.content
            await app.pool.flush_refusals()
            assert not [e for e in await app.store.refusals(0) if e["host"] == "no-such-site.invalid"]

    run(t())


def test_many_sites_do_not_fill_memory(tmp_path, upstream):
    """Choosing an interface for a site stores state for the one chosen only, and idle sites are forgotten."""
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, ctx):
            async with web_client(ports, ctx) as w:
                for n in range(5):
                    assert (await w.get(f"http://site.test/page{n}")).status_code == 200
            pool = app.pool
            assert len(pool._state) <= 5 and set(pool._by_host) >= {"site.test"}
            assert pool.forget_idle_sites(idle=3600) == 0  # just used: kept
            for st in pool._by_host["site.test"]:
                st.last_start -= 7200
            assert pool.forget_idle_sites(idle=3600) == 1
            assert "site.test" not in pool._by_host and not [k for k in pool._state if k[0] == "site.test"]
            async with web_client(ports, ctx) as w:  # and it is asked again as before
                assert (await w.get("http://site.test/again")).status_code == 200

    run(t())
