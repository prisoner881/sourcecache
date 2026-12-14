"""Learning limits, and telling a limit from a block, an outage, overload and flakiness."""

from sourcecache.learn import DAY, SLOT, learn

from .test_e2e import FAST, run, running

NOW = 1_800_000_000 - 1_800_000_000 % DAY + 15 * 3600  # 15:00 UTC
IPS = [f"203.0.113.{n}" for n in range(1, 9)]


def slot(ago_hours):
    t = int(NOW - ago_hours * 3600)
    return t - t % SLOT


def judge(rows, reset=None, since=0):
    return learn([("h", *r) for r in rows], since, {"h": reset} if reset else None, NOW)["h"]


def quota_days(sizes, reset_hour=1):
    """Each IP answers some times after the daily 01:10 reset, then is refused; another IP goes on."""
    rows = []
    for n, size in enumerate(sizes):
        day = NOW - NOW % DAY - (n // 2) * DAY + reset_hour * 3600 + 600  # two IPs use up their quota each day
        begin = int(day) + (n % 2) * 4 * 3600
        rows += [(IPS[n % 2], begin + k * SLOT, "ok", 1) for k in range(size)]
        rows.append((IPS[n % 2], begin + size * SLOT, "limit", 1))
        rows.append((IPS[5], begin + size * SLOT, "ok", 1))
    return rows


def test_a_daily_quota_per_ip_is_learned():
    v = judge(quota_days([20, 21, 19, 20, 21, 20]), reset=(1, 10))
    assert v["verdict"] == "limit_per_ip" and 19 <= v["limit"] <= 21 and v["confidence"] == "good"
    assert "per day" in v["text"] and "answered again within" in v["text"]


def test_few_or_scattered_counts_have_low_confidence():
    assert judge(quota_days([20, 21]), reset=(1, 10))["confidence"] == "low"
    assert judge(quota_days([3, 21, 9, 20, 5, 14]), reset=(1, 10))["confidence"] == "low"


def test_a_count_that_began_part_way_is_not_used():
    v = judge(quota_days([20, 21]), reset=(1, 10), since=NOW - 3600)
    assert v["verdict"] == "limit_per_ip" and v["limit"] is None


def test_refused_everywhere_from_the_start_is_a_block():
    v = judge([(ip, slot(h), "limit", 1) for ip in IPS for h in (1, 9)])
    assert v["verdict"] == "blocked" and v["confidence"] == "good"


def test_outage_then_recovery():
    before = [(IPS[0], slot(h), "ok", 2) for h in range(5, 40)]
    down = [(ip, slot(h), "server_error", 1) for ip in IPS[:3] for h in (0.5, 1.5)]
    v = judge(before + down)
    assert v["verdict"] == "outage" and v["last_answer"] == slot(5)
    assert judge(before + down + [(IPS[0], slot(0.1), "ok", 1)])["verdict"] == "flaky"


def test_overloaded_flaky_offline_and_healthy():
    ok = [(ip, slot(h), "ok", 5) for ip in IPS for h in range(10)]  # 400 answers
    assert judge(ok + [(IPS[n % 8], slot(n), "full", 2) for n in range(20)])["verdict"] == "overloaded"
    assert judge(ok + [(IPS[n % 8], slot(n), "network", 1) for n in range(30)])["verdict"] == "flaky"
    assert judge(ok + [(IPS[0], slot(1), "network", 1)])["verdict"] == "healthy"  # one slow connection
    assert judge([(IPS[0], slot(1), "home", 2)])["verdict"] == "offline"


def test_outcomes_are_counted_and_kept(tmp_path, upstream):
    extra = {"sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": False,
                          "rate_limit_body": ["(?i)rate limit reached"]}],
             "upstream_override": {"crt.sh": f"http://127.0.0.1:{upstream.port}"}}

    async def t():
        for n in range(2):  # counts add up over processes
            async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
                await c.get(f"https://crt.sh/?q=ok{n}&output=json")
                await c.get(f"https://crt.sh/?q=ok{n}&output=json")  # a hit: not an upstream request
                if n:
                    await c.get("https://crt.sh/?q=lim&output=json&tryagain_from=127.0.0.1,127.0.0.2,127.0.0.3")
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            rows, began = await app.store.outcomes(0)
            total = {}
            for host, ip, at, what, n in rows:
                assert host == "crt.sh" and at % SLOT == 0 and at >= began
                total[what] = total.get(what, 0) + n
            assert total == {"ok": 2, "limit": 3}
            assert (await app.service.stats())["learned"]["crt.sh"]["verdict"].startswith("limit")

    run(t())


def test_a_sources_own_way_to_say_not_found_is_an_answer(tmp_path, upstream):
    """Entra answers 400 for an unknown tenant."""
    from sourcecache.outbound import UpstreamResponse, _is_answer
    r = UpstreamResponse(400, "", [("Content-Type", "application/json")], b"{}", "", "h")
    assert _is_answer(r, "https://h/x", (400,)) and not _is_answer(r, "https://h/x", (404, 410))

    extra = {"sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": False, "negative_status": [403]}],
             "upstream_override": {"crt.sh": f"http://127.0.0.1:{upstream.port}"}}

    async def t():
        async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
            seen = {}
            app.pool.note = lambda host, iface, what: seen.setdefault(what, 0)
            await c.get("https://crt.sh/?q=no&output=json&forbid_from=127.0.0.1,127.0.0.2,127.0.0.3")
            assert list(seen) == ["other"]  # an HTML error page is still no answer

    run(t())


def test_rotation_goes_on_where_the_last_process_stopped(tmp_path, upstream):
    """One request per process must still use every interface in turn, for each host by itself."""
    extra = {"sources": [{"name": n, "limits": FAST, "crtsh_database": False} for n in ("crtsh", "rdap_domain")],
             "upstream_override": {h: f"http://127.0.0.1:{upstream.port}" for h in ("crt.sh", "rdap.org")}}

    async def t():
        for n in range(6):
            async with running(tmp_path, upstream, extra=extra) as (app, c, *_):
                await c.get(f"https://crt.sh/?q=turn{n}&output=json")
                await c.get(f"https://rdap.org/domain/turn{n}.example")
        for path in ("q=turn", "/domain/turn"):
            assert upstream.addresses(path) == {"127.0.0.1": 2, "127.0.0.2": 2, "127.0.0.3": 2}, path

    run(t())


def test_an_interface_never_used_for_a_host_comes_first(tmp_path, upstream):
    from sourcecache import config
    from sourcecache.config import Limits
    from sourcecache.outbound import OutboundPool
    import asyncio
    import time

    async def t():
        pool = OutboundPool(config.parse({"outbound": {"interfaces": [
            {"name": n, "address": a} for n, a in (("a", "127.0.0.1"), ("b", "127.0.0.2"), ("c", "127.0.0.3"))]}}))
        await pool.start(check_public_ips=False)
        now = time.time()
        # long before this machine started: still "used", so after the one never used
        pool.restore_use([("h", "interface:a", now - 13 * DAY), ("h", "interface:b", now - 12 * DAY)])
        got = []
        for _ in range(3):
            i = await pool.acquire("h", Limits(1, 0.0), set())
            got.append(i.name)
            await pool.release("h", i)
        assert got == ["c", "a", "b"]
        await pool.close()

    asyncio.run(t())


def test_a_few_failures_in_a_hundred_are_not_flaky():
    ok = [(IPS[n % 8], slot(n / 6), "ok", 1) for n in range(110)]
    failed = lambda k: [(IPS[n % 8], slot(n), "network", 1) for n in range(k)]
    assert judge(ok + failed(4))["verdict"] != "flaky"
    assert judge(ok + failed(8))["verdict"] == "flaky"
