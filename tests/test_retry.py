"""Reading a refusal's stated retry time, and keeping refusals in the cache database."""

import asyncio
import time

import pytest

from sourcecache.outbound import UpstreamError
from sourcecache import config
from sourcecache import retry

from .test_e2e import FAST, run, running

NOW = 1_800_000_000.0


@pytest.mark.parametrize("headers,body,expect,where", [
    ({"retry-after": "120"}, b"", 120, "Retry-After"),
    ({"retry-after": "Fri, 15 Jan 2027 08:00:00 GMT"}, b"", None, "Retry-After"),  # checked below
    ({"x-ratelimit-reset": str(int(NOW + 900))}, b"", 900, "x-ratelimit-reset"),
    ({"x-ratelimit-reset": "45"}, b"", 45, "x-ratelimit-reset"),
    ({"ratelimit-reset": "30"}, b"", 30, "ratelimit-reset"),
    ({}, b'{"error": "rate limited", "retry_after": 60}', 60, "body (JSON)"),
    ({}, b'{"errors": [{"resetAt": "%d"}]}' % int(NOW + 300), 300, "body (JSON)"),
    ({}, b"Rate limit reached. Please try again in 2 minutes.", 120, "body (text)"),
    ({}, b"Too many queries; retry after 30 seconds", 30, "body (text)"),
    ({}, b"Quota exceeded, resets in 1 hour", 3600, "body (text)"),
    ({}, b"Rate limit exceeded. Try again after: 22h18m2s.", 80282, "body (text)"),  # whois.godaddy.com
    ({}, b"Rate limit exceeded. Try again after: 51s.", 51, "body (text)"),
    ({}, b"Please wait: retry in 1 hour, 5 minutes and 10 seconds", 3910, "body (text)"),
    ({}, b"Try again in 2 minutes. 5 seconds is too soon", 120, "body (text)"),
    ({}, b"Blocked. Try again at 2027-01-15T08:00:00Z", None, "body (text)"),
    ({}, b"API count exceeded - Increase Quota with Membership", None, ""),
    ({}, b"", None, ""),
])
def test_stated_retry_time(headers, body, expect, where):
    wait, found = retry.stated(headers, body, now=NOW)
    assert found == where
    if expect is not None:
        assert wait == pytest.approx(expect, abs=1)
    elif where:
        assert wait == retry.MAX_WAIT or wait >= 0  # far in the future: clamped to a day
    else:
        assert wait is None


def test_retry_time_is_clamped_to_a_day():
    assert retry.stated({"retry-after": "999999"}, now=NOW)[0] == retry.MAX_WAIT
    assert retry.stated({"retry-after": "0"}, now=NOW)[0] == 0


def _cfg(upstream, **source):
    base = f"http://127.0.0.1:{upstream.port}"
    return {"sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": False, **source}],
            "upstream_override": {"crt.sh": base}}


async def _rows(app):
    await app.pool.flush_refusals()
    return await app.store.refusals(0), await app.store.availability()


def test_every_refusal_is_recorded_with_its_retry_time(tmp_path, upstream):
    extra = _cfg(upstream, rate_limit_body=["(?i)rate limit reached"])

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            t0 = time.time()
            await c.get("https://crt.sh/?q=a&output=json&ratelimit_from=127.0.0.1")       # 429, Retry-After: 30
            await c.get("https://crt.sh/?q=b&output=json&tryagain_from=127.0.0.2,127.0.0.3")  # "try again in 2 minutes"
            events, avail = await _rows(app)
            by = {(e["interface"], e["kind"]): e for e in events}
            e429 = by[("lo0", "http_429")]
            assert e429["status"] == 429 and e429["retry_from"] == "Retry-After" and e429["source"] == "crtsh"
            assert e429["retry_at"] - e429["at"] == pytest.approx(30, abs=1)
            eq = by[("lo1", "quota")]
            assert eq["retry_from"] == "body (text)" and eq["retry_at"] - eq["at"] == pytest.approx(120, abs=1)
            assert "try again in 2 minutes" in eq["detail"]
            # one availability row per host and IP (no public IP check here: keyed by interface)
            keys = {(a["host"], a["ip_key"]) for a in avail}
            assert {("crt.sh", f"interface:lo{i}") for i in range(3)} <= keys
            assert all(a["available_at"] > t0 for a in avail)
            st = await app.service.stats()
            assert {u["ip_key"] for u in st["unavailable"]} >= {"interface:lo0", "interface:lo1"}
            assert any(r["kind"] == "http_429" and r["count"] == 1 for r in st["refusals_24h"])

    run(t())


def test_availability_is_restored_after_a_restart(tmp_path, upstream):
    extra = _cfg(upstream, rate_limit_body=["(?i)rate limit reached"])

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            await c.get("https://crt.sh/?q=c&output=json&tryagain_from=127.0.0.1")
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            resting = (await app.service.stats())["resting"].get("crt.sh", {})
            assert set(resting) == {"lo0"} and 100 < resting["lo0"] <= 120
            await c.get("https://crt.sh/?q=d&output=json")
            assert "127.0.0.1" not in upstream.addresses("q=d")

    run(t())


def _backoff_cfg(upstream, **outbound):
    cfg = _cfg(upstream, rate_limit_status=[403])
    from .test_e2e import LOOPS
    cfg["outbound"] = {"interfaces": [{"name": f"lo{i}", "address": a} for i, a in enumerate(LOOPS)],
                       "public_ip_check": {"url": None}, "read_timeout": "5s", **outbound}
    return cfg


ALL3 = "forbid_from=127.0.0.1,127.0.0.2,127.0.0.3"


def test_tries_are_capped_and_a_refusing_host_rests_everywhere(tmp_path, upstream):
    extra = _backoff_cfg(upstream, max_tries=2, host_backoff="30m")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            r = await c.get(f"https://crt.sh/?q=cap&output=json&{ALL3}")
            assert r.status_code == 403
            assert upstream.count("q=cap") == 2  # the cap, not all three interfaces
            st = await app.service.stats()
            rests = st["resting"]["crt.sh"]
            assert set(rests) == {"lo0", "lo1", "lo2"}  # host-wide: the untried one too
            assert all(1790 < v <= 1800 for v in rests.values())
            assert st["rotation"]["crt.sh"]["refused_everywhere"] == 1
            r = await c.get("https://crt.sh/?q=next&output=json")
            assert r.status_code == 429 and upstream.count("q=next") == 0  # not asked while it rests
            events, avail = await _rows(app)
            hb = [e for e in events if e["kind"] == "host_backoff"]
            assert len(hb) == 1 and hb[0]["interface"] == "*" and hb[0]["status"] == 1

    run(t())


def test_a_source_can_set_its_own_first_host_wide_rest(tmp_path, upstream):
    extra = _backoff_cfg(upstream, max_tries=2, host_backoff="30m")
    extra["sources"][0]["host_backoff"] = "2m"

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            assert (await c.get(f"https://crt.sh/?q=own&output=json&{ALL3}")).status_code == 403
            rests = (await app.service.stats())["resting"]["crt.sh"]
            assert len(rests) == 3 and all(110 < v <= 120 for v in rests.values())

    run(t())


def test_a_moments_503_is_asked_once_more(tmp_path, upstream, monkeypatch):
    monkeypatch.setattr("sourcecache.outbound.BUSY_PAUSE", 0.01)

    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, retry_status=[503])) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=x&output=json&busy=one")
            assert r.status_code == 200 and upstream.count("busy=one") == 2
            r = await c.get("https://crt.sh/?q=x&output=json&busy=one")
            assert r.headers["x-source-cache"].startswith("HIT") and upstream.count("busy=one") == 2

    run(t())


def test_a_normal_answer_carries_no_retry_after(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream)) as (app, c, *_):
            for state in ("MISS", "HIT"):
                r = await c.get("https://crt.sh/?q=x&output=json&poll=1")
                assert r.status_code == 200 and r.headers["x-source-cache"].startswith(state)
                assert "retry-after" not in r.headers
            r = await c.get("https://crt.sh/?q=lim&output=json&ratelimit_from=127.0.0.1,127.0.0.2,127.0.0.3")
            assert r.status_code == 429 and "retry-after" in r.headers  # a refusal keeps it

    run(t())


def test_host_backoff_doubles_survives_restarts_and_resets_on_success(tmp_path, upstream):
    extra = _backoff_cfg(upstream, max_tries=3, host_backoff="30m")

    def clear(app):  # let the host be asked again without waiting
        for st in app.pool._state.values():
            st.rest_until = 0.0
        app.pool.host_rest_until.clear()

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            await c.get(f"https://crt.sh/?q=x1&output=json&{ALL3}")
            assert app.pool.host_streak["crt.sh"] == 1
            clear(app)
            await c.get(f"https://crt.sh/?q=x2&output=json&{ALL3}")
            rests = (await app.service.stats())["resting"]["crt.sh"]
            assert all(3590 < v <= 3600 for v in rests.values())  # 30 min doubled
            await app.pool.flush_refusals()
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):  # a new process
            assert app.pool.host_streak["crt.sh"] == 2
            rests = (await app.service.stats())["resting"]["crt.sh"]
            assert set(rests) == {"lo0", "lo1", "lo2"}  # the host-wide rest was restored
            clear(app)
            await c.get(f"https://crt.sh/?q=x3&output=json&{ALL3}")
            assert all(7190 < v <= 7200 for v in (await app.service.stats())["resting"]["crt.sh"].values())
            clear(app)
            r = await c.get("https://crt.sh/?q=ok&output=json")
            assert r.status_code == 200 and "crt.sh" not in app.pool.host_streak  # answered: starts over

    run(t())


def test_a_stated_retry_time_sets_the_host_wide_rest(tmp_path, upstream):
    """"Retry-After: 30" from every interface: the host rests a minute, not half an hour."""
    async def t():
        async with running(tmp_path, upstream, extra=_backoff_cfg(upstream, max_tries=3, host_backoff="30m")) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=stated&output=json&ratelimit_from=127.0.0.1,127.0.0.2,127.0.0.3")
            assert r.status_code == 429
            rests = (await app.service.stats())["resting"]["crt.sh"]
            assert len(rests) == 3 and all(50 < v <= 60 for v in rests.values())  # default_cooldown at least

    run(t())


def test_a_burst_limit_on_all_addresses_gets_a_moment(tmp_path, upstream, monkeypatch):
    """"Retry-After: 0" everywhere: pause between tries instead of spending ten addresses in half a second."""
    monkeypatch.setattr("sourcecache.outbound.BURST_PAUSE", 0.1)
    extra = _backoff_cfg(upstream, max_tries=10)
    extra["outbound"]["interfaces"] = [{"name": f"lo{i}", "address": f"127.0.0.{i + 1}"} for i in range(9)]

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=burst1&output=json&burst=0.25")
            assert r.status_code == 200 and upstream.count("q=burst1") == 4  # refused at 0, 0 and 0.1 s
            r = await c.get("https://crt.sh/?q=burst2&output=json&burst=60")
            assert r.status_code == 429 and upstream.count("q=burst2") == 5

    run(t())


def test_a_host_that_is_down_fails_fast(tmp_path, upstream):
    """Four interfaces without a connection: the host is down. For a minute, one try per request."""
    from .conftest import free_port

    extra = _backoff_cfg(upstream, max_tries=10)
    extra["outbound"]["interfaces"] = [{"name": f"lo{i}", "address": f"127.0.0.{i + 1}"} for i in range(9)]
    extra["upstream_override"] = {"crt.sh": f"http://127.0.0.1:{free_port()}"}  # nothing listens there

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            assert (await c.get("https://crt.sh/?q=down1&output=json")).status_code == 502
            assert app.pool.rotation["crt.sh"]["refusals"] == 4
            assert (await c.get("https://crt.sh/?q=down2&output=json")).status_code == 502
            assert app.pool.rotation["crt.sh"]["refusals"] == 5

    run(t())


def test_backoff_is_capped(tmp_path, upstream):
    extra = _backoff_cfg(upstream, max_tries=3, host_backoff="30m", host_backoff_max="1h")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            app.pool.host_streak["crt.sh"] = 10
            await c.get(f"https://crt.sh/?q=y&output=json&{ALL3}")
            assert all(v <= 3600 for v in (await app.service.stats())["resting"]["crt.sh"].values())

    run(t())


def test_a_long_stated_wait_is_not_doubled(tmp_path, upstream):
    """GoDaddy's daily quota: refused after two earlier rests, it said 18.7 hours and rested 24."""
    async def t():
        async with running(tmp_path, upstream, extra=_backoff_cfg(upstream)) as (app, *_):
            app.pool.host_streak["rdap.registrar.test"] = 2
            assert app.pool.back_off_host("rdap.registrar.test", first=67345.0) == 67345.0
            app.pool.host_streak["rdap.other.test"] = 2  # a short one still doubles
            assert app.pool.back_off_host("rdap.other.test", first=60.0) >= 240.0

    run(t())


def _awake(app):
    for st in app.pool._state.values():
        st.rest_until = 0.0
    getattr(app.pool, "host_rest_until", {}).clear()


def test_an_answer_ends_the_doubling_for_the_next_process_too(tmp_path, upstream):
    extra = _backoff_cfg(upstream, max_tries=3, host_backoff="30m")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            await c.get(f"https://crt.sh/?q=e1&output=json&{ALL3}")
            assert app.pool.host_streak["crt.sh"] == 1
            _awake(app)
            assert (await c.get("https://crt.sh/?q=fine&output=json")).status_code == 200
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            assert "crt.sh" not in app.pool.host_streak
            assert any(e["kind"] == "host_backoff" for e in await app.store.refusals(0))  # history kept

    run(t())


def test_doubling_is_remembered_past_a_full_day_rest(tmp_path, upstream):
    extra = _backoff_cfg(upstream)

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            at = time.time() - 86400 - 60  # the rest began just over a day ago and has ended
            await app.store.record_refusal(dict(at=at, host="crt.sh", interface="*", kind="host_backoff", status=7,
                                                retry_at=at + 86400, retry_from="host backoff x7"))
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            assert app.pool.host_streak["crt.sh"] == 7

    run(t())


def test_requests_refused_together_double_the_rest_once(tmp_path, upstream):
    extra = _backoff_cfg(upstream, max_tries=3, host_backoff="30m")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            await asyncio.gather(*(c.get(f"https://crt.sh/?q=t{n}&slow=0.3&output=json&{ALL3}") for n in range(3)))
            assert app.pool.host_streak["crt.sh"] == 1
            hb = [e for e in (await _rows(app))[0] if e["kind"] == "host_backoff"]
            assert len(hb) == 1

    run(t())


def test_not_found_is_an_answer_but_an_html_error_page_is_not():
    from sourcecache.outbound import UpstreamResponse, _is_answer

    def answer(status, ctype):
        return _is_answer(UpstreamResponse(status, "", [("Content-Type", ctype)], b"", "", "h"), "https://h/x")
    assert answer(404, "application/rdap+json") and answer(410, "")
    assert not answer(404, "text/html; charset=utf-8")
    assert not answer(403, "application/json") and not answer(500, "application/json")


def test_a_browser_check_is_not_tried_from_other_interfaces(tmp_path, upstream):
    """It refuses programs, whichever address they come from: one request, then the host rests."""
    async def t():
        async with running(tmp_path, upstream, extra=_backoff_cfg(upstream, max_tries=3)) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=bot&output=json&botcheck=1")
            assert r.status_code == 429 and r.headers["x-source-cache"].startswith("MISS")
            assert upstream.count("q=bot") == 1
            assert set((await app.service.stats())["resting"]["crt.sh"]) == {"lo0", "lo1", "lo2"}
            (event,) = [e for e in (await _rows(app))[0]]
            assert event["kind"] == "host_backoff" and "browser check" in event["detail"]
            await app.store.add_outcomes(app.pool.take_outcomes())
            assert (await app.service.stats())["learned"]["crt.sh"]["verdict"] == "browser_check"

    run(t())


def test_total_interval_spaces_requests_over_all_interfaces(tmp_path, upstream):
    """A site's crawl delay is for the crawler as a whole, not for each of its addresses."""
    cfg = _backoff_cfg(upstream)
    cfg["sources"][0]["limits"] = {"concurrency": 4, "interval": "0s", "total_interval": "400ms"}

    async def t():
        async with running(tmp_path, upstream, extra=cfg) as (app, c, *_):
            t0 = time.monotonic()
            await asyncio.gather(*(c.get(f"https://crt.sh/?q=p{n}&output=json") for n in range(3)))
            assert 0.75 < time.monotonic() - t0 < 2
            assert len(upstream.addresses("q=p")) == 3  # still from each in turn
        async with running(tmp_path, upstream, extra=cfg) as (app, c, *_):  # known to the next process
            assert app.pool._host_last["crt.sh"] > time.monotonic() - 5

    run(t())


REFUSE_ALL = "ratelimit_from=127.0.0.1,127.0.0.2,127.0.0.3"


def test_a_key_has_its_own_quota_whatever_the_address(tmp_path, upstream):
    """A keyed request goes out from one address and stops at the first refusal; the key rests, while
    requests without it (and with another key) are still sent, spread over all addresses."""
    extra = _cfg(upstream, key_headers=["authorization"])
    key = {"Authorization": "Bearer k1"}

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            for n in range(4):
                assert (await c.get(f"https://crt.sh/?q=k{n}&output=json&lane=1", headers=key)).status_code == 200
            assert len(upstream.addresses("lane=1")) == 1  # one key, one address
            r = await c.get(f"https://crt.sh/?q=over&output=json&{REFUSE_ALL}", headers=key)
            assert r.status_code == 429 and upstream.count("q=over") == 1  # not tried elsewhere
            r = await c.get("https://crt.sh/?q=later&output=json", headers=key)
            assert r.status_code == 429 and upstream.count("q=later") == 0  # the key rests
            for n in range(3):  # no key: not affected, and spread
                assert (await c.get(f"https://crt.sh/?q=n{n}&output=json&lane=2")).status_code == 200
            assert len(upstream.addresses("lane=2")) == 3
            r = await c.get("https://crt.sh/?q=other&output=json", headers={"Authorization": "Bearer k2"})
            assert r.status_code == 200  # another key has its own quota
            st = await app.service.stats()
            lanes = st["keys"]
            assert len(lanes) == 2 and "crt.sh" not in st["resting"] and "k1" not in str(lanes)
            assert sorted((v["sent"], v["refused"], v["resting_for"] > 0) for v in lanes.values()) == [(1, 0, False), (5, 1, True)]
            assert all(25 < v["resting_for"] <= 30 for v in lanes.values() if v["refused"])  # as stated: Retry-After 30

    run(t())


def test_a_refusal_without_a_key_still_moves_on(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, key_headers=["authorization"])) as (app, c, *_):
            r = await c.get(f"https://crt.sh/?q=open&output=json&{REFUSE_ALL}")
            assert r.status_code == 429 and upstream.count("q=open") == 3

    run(t())


def _shared_cfg(upstream, whois, **limit):
    """crt.sh and dns.google stand for two hosts of one registrar, whois.test for its WHOIS server."""
    cfg = _backoff_cfg(upstream, shared_limits={"reg": {
        "hosts": ["crt.sh", "dns.google", "whois.test"], "interval": "10ms", **limit}})
    cfg["upstream_override"] |= {"dns.google": f"http://127.0.0.1:{upstream.port}",
                                 "whois.test": f"127.0.0.1:{whois.server_address[1]}"}
    return cfg


def test_one_refusal_of_a_shared_limit_rests_all_its_hosts(tmp_path, upstream, whois_upstream):
    """GoDaddy's 10,000 a day count all our addresses, RDAP and WHOIS together. Each refusal was tried again
    from nine more addresses, and each of its four hosts was asked on its own: up to 40 questions for nothing."""
    extra = _shared_cfg(upstream, whois_upstream)

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            r = await c.get("https://crt.sh/?q=one&output=json&ratelimit_from=127.0.0.1,127.0.0.2,127.0.0.3")
            assert r.status_code == 429 and upstream.count("q=one") == 1  # not tried from another address
            r = await c.get("https://dns.google/resolve?name=other.test&type=A")
            assert r.status_code == 429 and upstream.count("other.test") == 0  # its other host is not asked
            with pytest.raises(UpstreamError):
                await app.whois._fill("whois.test", "a.test", b"a.test\r\n", b"k" * 32)
            assert whois_upstream.log == []
            await app.pool.flush_refusals()
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):  # known to the next process
            assert (await c.get("https://dns.google/resolve?name=other.test&type=A")).status_code == 429
            assert upstream.count("other.test") == 0

    run(t())


def test_a_403_that_means_refused_rests_a_shared_limit(tmp_path, upstream, whois_upstream):
    """Wikidata's "respect our robot policy" is a 403: it was passed on as an answer, and 700 questions followed."""
    async def t():
        async with running(tmp_path, upstream, extra=_shared_cfg(upstream, whois_upstream)) as (app, *_):
            app.pool.refused("crt.sh", app.pool.ifaces[0], 6 * 3600, kind="http_403", retry_from="source setting")
            left = (await app.service.stats())["resting"]
            assert all(v > 21000 for h in ("crt.sh", "dns.google") for v in left[h].values())
            assert len(left["crt.sh"]) == len(app.pool.ifaces)

    run(t())


def test_a_whois_refusal_rests_the_shared_limit_too(tmp_path, upstream, whois_upstream):
    extra = _shared_cfg(upstream, whois_upstream)

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            with pytest.raises(Exception):
                await app.whois._fill("whois.test", "limited", b"limited\r\n", b"k" * 32)
            assert len(whois_upstream.log) == 1
            assert (await c.get("https://crt.sh/?q=after&output=json")).status_code == 429
            assert upstream.count("q=after") == 0

    run(t())


def test_a_longer_stated_wait_extends_a_shared_rest(tmp_path, upstream, whois_upstream):
    async def t():
        async with running(tmp_path, upstream, extra=_shared_cfg(upstream, whois_upstream)) as (app, *_):
            i = app.pool.ifaces[0]
            app.pool.refused("crt.sh", i, 58, kind="http_429", retry_from="Retry-After")
            app.pool.refused("whois.test", i, 86400, kind="whois", retry_from="body")
            left = (await app.service.stats())["resting"]
            assert all(v > 86000 for h in ("crt.sh", "dns.google", "whois.test") for v in left[h].values())

    run(t())


def test_a_shared_limit_has_one_pace_and_a_short_queue(tmp_path, upstream, whois_upstream):
    extra = _shared_cfg(upstream, whois_upstream, interval="300ms", max_wait="700ms")

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            t0 = time.monotonic()
            rs = await asyncio.gather(*(c.get(f"https://crt.sh/?q=s{n}&output=json") for n in range(3)),
                                      c.get("https://dns.google/resolve?name=s.test&type=A"),
                                      c.get("https://crt.sh/?q=s9&output=json"))
            codes = sorted(r.status_code for r in rs)
            assert codes == [200, 200, 200, 200, 429]  # one at once, three in line; the queue is answered "ask again later" beyond max_wait
            assert time.monotonic() - t0 > 0.85
            assert min(int(r.headers["retry-after"]) for r in rs if r.status_code == 429) >= 1

    run(t())


def test_shared_limits_are_checked_and_can_be_switched_off(tmp_path):
    c = config.parse({}, base_dir=tmp_path)
    assert [g.name for g in c.shared_limits] == ["godaddy", "wikidata"] and "whois.brandsight.com" in c.shared_limits[0].hosts
    # Wikimedia counts all our addresses together and blocks who asks faster (403): one pace, one refusal for all
    w = next(s for s in c.sources if s.name == "wikidata")
    assert set(w.hosts) == set(c.shared_limits[1].hosts) and w.rate_limit_status == (403,) and w.rate_limit_cooldown == 6 * 3600
    with pytest.raises(config.ConfigError):
        config.parse({"outbound": {"shared_limits": {"a": {"hosts": ["x.test"]}, "b": {"hosts": ["x.test"]}}}},
                     base_dir=tmp_path)
    assert config.parse({"outbound": {"shared_limits": {"godaddy": None, "wikidata": None}}}, base_dir=tmp_path).shared_limits == []


def test_another_name_of_the_same_servers_shares_the_limit(tmp_path, upstream, monkeypatch):
    """rdap.123-reg.co.uk, rdap.meshdigital.com and more are GoDaddy's servers under other names. Asked while GoDaddy
    had us blocked, each started the 24 hours again: the block of December 24 never ended."""
    from sourcecache import outbound
    looked = []

    async def names(host):
        looked.append(host)
        return {"rdap.alias.test": ["prod.registrar.test"], "whois.alias.test": ["x.whois.registrar.test."]}.get(host, [host])

    monkeypatch.setattr(outbound, "canonical_names", names)
    cfg = _backoff_cfg(upstream, shared_limits={"reg": {
        "hosts": ["crt.sh"], "servers": ["*.registrar.test"], "interval": "10ms"}})

    async def t():
        async with running(tmp_path, upstream, extra=cfg) as (app, *_):
            pool, lim = app.pool, app.config.default_limits
            pool.refused("crt.sh", pool.ifaces[0], 50000, kind="http_429", retry_from="Retry-After")
            for h in ("rdap.alias.test", "whois.alias.test"):  # first asked while the limit rests
                with pytest.raises(outbound.AllInterfacesResting) as e:
                    await pool.acquire(h, lim, set())
                assert e.value.retry_after > 49000
            assert await pool.acquire("rdap.other.test", lim, set())  # another registrar is asked as ever
            assert await pool.acquire("www.alias.test", lim, set())  # and only registrars' servers are looked up
            await pool.acquire("rdap.other.test", lim, set())
            assert looked == ["rdap.alias.test", "whois.alias.test", "rdap.other.test"]
            _awake(app)
            pool.refused("whois.alias.test", pool.ifaces[0], 40000, kind="whois", retry_from="body")
            for h in ("crt.sh", "rdap.alias.test"):  # and the other way round
                with pytest.raises(outbound.AllInterfacesResting):
                    await pool.acquire(h, lim, set())

    run(t())


def test_a_failed_name_lookup_does_not_stop_a_question(tmp_path, upstream, monkeypatch):
    from sourcecache import outbound

    async def names(host):
        raise OSError("no answer")

    monkeypatch.setattr(outbound, "canonical_names", names)

    async def t():
        async with running(tmp_path, upstream) as (app, *_):
            assert await app.pool.acquire("rdap.some.test", app.config.default_limits, set())

    run(t())


def test_a_shared_limit_can_use_one_interface_only(tmp_path, upstream, whois_upstream):
    """Wikimedia wants to know a client by one address: no other stands in, not even while that one is down."""
    extra = _shared_cfg(upstream, whois_upstream)
    only = extra["outbound"]["interfaces"][1]["name"]
    extra["outbound"]["shared_limits"]["reg"]["interface"] = only

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            rs = await asyncio.gather(*(c.get(f"https://crt.sh/?q=o{n}&output=json") for n in range(4)))
            assert [r.status_code for r in rs] == [200] * 4
            assert {i.name: i.requests for i in app.pool.ifaces if i.requests} == {only: 4}
            app.pool.rest("crt.sh", next(i for i in app.pool.ifaces if i.name == only), 60)
            assert (await c.get("https://crt.sh/?q=o9&output=json")).status_code == 429
            assert upstream.count("q=o9") == 0

    run(t())


def test_shared_limit_settings_are_merged_key_by_key(tmp_path):
    ifs = [{"name": "a", "address": "127.0.0.1"}, {"name": "b", "address": "127.0.0.2"}]
    c = config.parse({"outbound": {"interfaces": ifs, "shared_limits": {"wikidata": {"interface": "b"}}}}, base_dir=tmp_path)
    god, wiki = c.shared_limits
    assert (god.name, god.interface, wiki.interface, wiki.interval) == ("godaddy", None, "b", 6.0)
    assert "query.wikidata.org" in wiki.hosts
    with pytest.raises(config.ConfigError):
        config.parse({"outbound": {"interfaces": ifs, "shared_limits": {"wikidata": {"interface": "z"}}}}, base_dir=tmp_path)
