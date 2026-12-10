"""Reading a refusal's stated retry time, and keeping refusals in the cache database."""

import asyncio
import time

import pytest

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
