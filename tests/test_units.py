import asyncio
import json
import time

import dns.message
import dns.rcode
import dns.rrset
import pytest

from sourcecache import config, keys, ttl, validate
from sourcecache.config import Limits
from sourcecache.outbound import AllInterfacesResting, OutboundPool, OutIface, retry_after_seconds
from sourcecache.store import Entry, SQLiteStore


# -- configuration -----------------------------------------------------------------------
def test_durations_and_sizes():
    assert config.duration("30d") == 30 * 86400
    assert config.duration("500ms") == 0.5
    assert config.duration(12) == 12
    assert config.size("512MiB") == 512 * 2**20
    with pytest.raises(config.ConfigError):
        config.duration("soon")


def test_max_ttl_cannot_exceed_30_days():
    with pytest.raises(config.ConfigError):
        config.parse({"cache": {"max_ttl": "31d"}})


def test_source_ttl_is_capped_by_max_ttl():
    c = config.parse({"cache": {"max_ttl": "2d"}, "sources": [{"name": "sec_archives", "ttl": "30d"}]})
    s = next(s for s in c.sources if s.name == "sec_archives")
    assert s.ttl == 2 * 86400


def test_user_sources_merge_by_name_and_new_ones_match_first():
    c = config.parse({"sources": [
        {"name": "crtsh", "ttl": "1h"},
        {"name": "gleif", "enabled": False},
        {"name": "mine", "hosts": ["crt.sh"], "paths": ["/special*"], "ttl": "5m"},
    ]})
    names = [s.name for s in c.sources]
    assert names[0] == "mine" and "gleif" not in names
    assert c.source_for("crt.sh", "/special/x").name == "mine"
    crt = c.source_for("crt.sh", "/")
    assert crt.name == "crtsh" and crt.ttl == 3600 and crt.validate == "crtsh"


def test_source_matching():
    c = config.parse({})
    assert c.source_for("rdap.org", "/domain/example.com").name == "rdap_domain"
    assert c.source_for("rdap.arin.net", "/registry/ip/192.0.2.1").name == "rdap_ip"
    assert c.source_for("rdap.db.ripe.net", "/autnum/3333").name == "rdap_ip"
    assert c.source_for("www.sec.gov", "/Archives/edgar/data/1/2/").name == "sec_archives"
    assert c.source_for("www.sec.gov", "/files/company_tickers.json").name == "sec"
    assert c.source_for("login.microsoftonline.com", "/example.com/.well-known/openid-configuration").name == "entra"
    assert c.source_for("login.microsoftonline.com", "/common/oauth2/v2.0/token") is None
    assert c.intercepts("login.microsoftonline.com")
    assert not c.intercepts("example.com")
    assert c.limits_for(c.source_for("rdap.org", "/domain/x"), "rdap.org") == Limits(2, 0.5)


# -- keys --------------------------------------------------------------------------------
def test_query_order_does_not_matter():
    a = keys.normalize("https", "CRT.sh", 443, "/", "q=%25.example.com&exclude=expired&output=json")
    b = keys.normalize("https", "crt.sh", None, "/", "output=json&q=%25.example.com&exclude=expired")
    assert a == b and keys.http_key(a) == keys.http_key(b)
    assert keys.normalize("https", "h", 8443, "/p", "") == "https://h:8443/p"


def test_credentials_are_detected():
    assert keys.has_credentials([("Authorization", "Bearer x")], "")
    assert keys.has_credentials([("X-API-Key", "x")], "")
    assert keys.has_credentials([], "domain=x&api_key=secret")
    assert not keys.has_credentials([("Accept", "application/json")], "q=x")


def test_doh_post_key_ignores_message_id():
    q1 = dns.message.make_query("example.com", "A")
    q1.id = 1
    q2 = dns.message.make_query("example.com", "A")
    q2.id = 2
    assert keys.doh_post_key("https://dns.google/dns-query", q1.to_wire()) == \
        keys.doh_post_key("https://dns.google/dns-query", q2.to_wire())


# -- TTLs --------------------------------------------------------------------------------
def test_http_header_ttl():
    assert ttl.from_http_headers({"cache-control": "public, max-age=600"}).seconds == 600
    assert ttl.from_http_headers({"cache-control": "s-maxage=60, max-age=600", "age": "10"}).seconds == 50
    t = ttl.from_http_headers({"cache-control": "no-store"})
    assert t.no_store and t.seconds is None
    assert ttl.from_http_headers({"cache-control": "max-age=0"}).no_store
    now = time.time()
    exp = ttl.from_http_headers({"expires": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(now + 120))},
                                now)
    assert 100 < exp.seconds <= 121
    assert ttl.from_http_headers({}).seconds is None


def test_effective_ttl_is_the_shortest():
    assert ttl.effective(86400, 30 * 86400, 600, None) == 600
    assert ttl.effective(3600, 30 * 86400, None, 7200) == 3600
    assert ttl.effective(40 * 86400, 30 * 86400) == 30 * 86400


def test_html_404_from_a_json_source_is_not_a_negative_answer():
    c = config.parse({})
    crtsh = next(s for s in c.sources if s.name == "crtsh")
    rdap = next(s for s in c.sources if s.name == "rdap_domain")
    html = b'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head><title>404 Not Found</title>'
    v = validate.check(crtsh, 404, {"content-type": "text/html; charset=iso-8859-1"}, html)
    assert not v.store and "HTML" in v.reason
    assert not validate.check(crtsh, 404, {}, html).store  # sniffed without a content type
    v = validate.check(rdap, 404, {"content-type": "application/rdap+json"}, b'{"errorCode": 404}')
    assert v.store and v.negative
    assert validate.check(rdap, 404, {}, b"").store  # an empty 404 is still "not found"
    anyv = next(s for s in c.sources if s.validate == "any")
    assert validate.check(anyv, 404, {"content-type": "text/html"}, html).store


def test_redirect_to_the_home_page_is_not_cached():
    src = next(s for s in config.parse({}).sources if s.name == "dnshistory")
    chk = lambda loc, host="dnshistory.org", path="/subdomains/1/example.com": validate.check(
        src, 301, {"location": loc}, b"", host, path)
    assert not chk("https://dnshistory.org/").store
    assert not chk("/").store
    assert not chk("https://DNSHistory.org").store
    assert chk("https://dnshistory.org/subdomains/1/example.com/").store  # trailing-slash fix-up
    assert chk("https://www.dnshistory.org/").store                     # another host: a real redirect
    assert chk("/?page=2").store
    assert chk("https://dnshistory.org/", path="/").store               # asked for the root anyway
    rdap = next(s for s in config.parse({}).sources if s.name == "rdap_domain")
    assert validate.check(rdap, 302, {"location": "https://rdap.verisign.com/com/v1/domain/x.com"}, b"",
                          "rdap.org", "/domain/x.com").store


def test_crtsh_validation_accepts_certificates_and_refuses_html():
    crtsh = next(s for s in config.parse({}).sources if s.name == "crtsh")
    ok = lambda ctype, body, status=200: validate.check(crtsh, status, {"content-type": ctype}, body).store
    assert ok("application/json", b'[{"id": 1}]')
    assert ok("application/json", b"[]")
    assert not ok("application/json", b'{"error": "x"}')
    assert ok("application/pkix-cert", b"-----BEGIN CERTIFICATE-----\nMIIF\n-----END CERTIFICATE-----\n")
    assert not ok("text/html", b"<html><body>Sorry, something went wrong</body></html>")
    assert not ok("", b"<!DOCTYPE html><html>")
    assert not ok("application/pkix-cert", b"")


def test_min_ttl_floors_stated_ttls_only():
    day = 86400.0
    # SEC-style max-age=13 cannot cut a 1d source below the 1d floor
    assert ttl.effective(day, 30 * day, 13, None, min_ttl=day) == day
    # wikidata: max-age=300 on a 7d source is floored to 1d, not raised to 7d
    assert ttl.effective(7 * day, 30 * day, 300, None, min_ttl=day) == day
    # a long stated TTL still applies between the floor and the source TTL
    assert ttl.effective(7 * day, 30 * day, 2 * day, None, min_ttl=day) == 2 * day
    # the floor never raises a short configured TTL (negative_ttl 1h)
    assert ttl.effective(3600, 30 * day, 60, None, min_ttl=day) == 3600
    # DNS record TTLs are floored too
    assert ttl.effective(day, 30 * day, None, 300, min_ttl=day) == day
    # min_ttl 0 keeps the old behaviour
    assert ttl.effective(day, 30 * day, 13, None, min_ttl=0) == 13


def test_user_agent_replaces_only_generic_ones():
    from sourcecache.service import upstream_headers
    src = config.Source(name="sec", hosts=["www.sec.gov"], user_agent="Acme ops@example.com")
    ua = lambda hs: [v for k, v in upstream_headers(src, hs) if k.lower() == "user-agent"]
    assert ua([]) == ["Acme ops@example.com"]
    assert ua([("User-Agent", "python-httpx/0.28.1")]) == ["Acme ops@example.com"]
    assert ua([("user-agent", "curl/8.18.0"), ("Accept", "*/*")]) == ["Acme ops@example.com"]
    assert ua([("User-Agent", "python-requests/2.32")]) == ["Acme ops@example.com"]
    assert ua([("User-Agent", "domainfinder me@example.org")]) == ["domainfinder me@example.org"]
    # a tool that names itself without a contact (Wikidata's robot policy answers 403): the operator's is added
    assert ua([("User-Agent", "structurefinder/0.22.0")]) == ["structurefinder/0.22.0 (Acme ops@example.com)"]
    assert ua([("User-Agent", "x/1 (+https://example.org/bot)")]) == ["x/1 (+https://example.org/bot)"]
    plain = config.Source(name="x", hosts=["x"])
    assert upstream_headers(plain, [("User-Agent", "curl/8")]) == [("User-Agent", "curl/8")]
    assert upstream_headers(None, []) == []


def test_daily_reset_rests_until_the_next_reset():
    import datetime as dt
    from sourcecache.service import seconds_until_utc
    t = dt.datetime(2026, 12, 10, 20, 18, tzinfo=dt.timezone.utc).timestamp()  # 3:18 PM EST
    assert seconds_until_utc(1, 10, t) == (4 * 3600 + 52 * 60)  # 01:10 UTC tomorrow
    t = dt.datetime(2026, 12, 11, 0, 40, tzinfo=dt.timezone.utc).timestamp()
    assert seconds_until_utc(1, 10, t) == 30 * 60
    t = dt.datetime(2026, 12, 11, 1, 10, 30, tzinfo=dt.timezone.utc).timestamp()  # just after: tomorrow's
    assert seconds_until_utc(1, 10, t) == 24 * 3600 - 30
    ht = next(s for s in config.parse({}).sources if s.name == "hackertarget")
    assert ht.rate_limit_reset_utc == (1, 10)
    with pytest.raises(config.ConfigError):
        config.parse({"sources": [{"name": "hackertarget", "rate_limit_reset_utc": "25:00"}]})


def test_global_user_agent_for_every_source():
    c = config.parse({"user_agent": "Acme ops@example.com",
                      "sources": [{"name": "sec", "user_agent": "SEC-specific a@b.c"}]})
    assert all(s.user_agent for s in c.sources)
    assert next(s for s in c.sources if s.name == "sitedossier").user_agent == "Acme ops@example.com"
    assert next(s for s in c.sources if s.name == "sec").user_agent == "SEC-specific a@b.c"
    assert all(s.user_agent is None for s in config.parse({}).sources)


def test_user_agent_config():
    c = config.parse({"sources": [{"name": "sec", "user_agent": "Acme ops@example.com"}]})
    assert next(s for s in c.sources if s.name == "sec").user_agent == "Acme ops@example.com"
    assert next(s for s in c.sources if s.name == "wikidata").user_agent is None


def test_min_ttl_config():
    c = config.parse({})
    assert c.min_ttl == 86400
    # kept their full time whatever the source states, as domainfinder does
    assert {s.name: s.min_ttl / 86400 for s in c.sources if s.min_ttl is not None} == {
        "rdap_domain": 3, "rdap_registrar": 3, "gleif": 7, "sec": 7,
        "securitytrails": 7, "whoisxml": 7, "domaintools": 7, "viewdns": 7,  # paid: bought once a week
        "prospeo": 7, "prospeo_account": 0}  # the credits left are never answered from the cache
    assert all(s.min_ttl == s.ttl for s in c.sources if s.min_ttl)
    assert c.whois_ttl == 7 * 86400
    c = config.parse({"cache": {"min_ttl": "0s"},
                      "sources": [{"name": "doh", "min_ttl": "5m"}]})
    assert c.min_ttl == 0
    assert next(s for s in c.sources if s.name == "doh").min_ttl == 300


def _dns_answer(rcode=dns.rcode.NOERROR, ttl_s=300, soa=None):
    q = dns.message.make_query("example.com", "A")
    r = dns.message.make_response(q)
    r.set_rcode(rcode)
    if ttl_s is not None:
        r.answer.append(dns.rrset.from_text("example.com.", ttl_s, "IN", "A", "192.0.2.1"))
    if soa:
        r.authority.append(dns.rrset.from_text("example.com.", soa[0], "IN", "SOA",
                                               f"ns. host. 1 7200 3600 1209600 {soa[1]}"))
    return r.to_wire()


def test_dns_wire_ttl():
    info = ttl.from_dns_wire(_dns_answer(ttl_s=300))
    assert info.ok and not info.negative and info.ttl == 300
    info = ttl.from_dns_wire(_dns_answer(dns.rcode.NXDOMAIN, None, soa=(900, 120)))
    assert info.ok and info.negative and info.ttl == 120
    assert not ttl.from_dns_wire(_dns_answer(dns.rcode.SERVFAIL, None)).ok


def test_dns_json_ttl():
    body = json.dumps({"Status": 0, "TC": False, "Answer": [{"name": "x.", "type": 1, "TTL": 42, "data": "1.2.3.4"},
                                                            {"name": "x.", "type": 1, "TTL": 99, "data": "1.2.3.5"}]})
    assert ttl.from_dns_json(body.encode()).ttl == 42
    nx = json.dumps({"Status": 3, "Authority": [{"type": 6, "TTL": 1800, "data": "ns. h. 1 2 3 4 60"}]})
    info = ttl.from_dns_json(nx.encode())
    assert info.negative and info.ttl == 60
    assert not ttl.from_dns_json(b'{"Status": 2}').ok


# -- validation --------------------------------------------------------------------------
def _src(name):
    return next(s for s in config.parse({}).sources if s.name == name)


def test_crtsh_html_error_is_not_stored():
    v = validate.check(_src("crtsh"), 200, {}, b"<html>Sorry, something went wrong</html>")
    assert not v.store
    assert validate.check(_src("crtsh"), 200, {}, b'[{"id": 1}]').store
    assert validate.check(_src("crtsh"), 200, {}, b"[]").store


def test_rdap_validation():
    s = _src("rdap_domain")
    assert validate.check(s, 200, {}, b'{"objectClassName": "domain"}').store
    assert not validate.check(s, 200, {}, b'{"foo": 1}').store
    neg = validate.check(s, 404, {}, b"")
    assert neg.store and neg.negative
    assert validate.check(s, 302, {"location": "https://rdap.verisign.com/x"}, b"").store
    assert not validate.check(s, 302, {}, b"").store
    assert not validate.check(s, 429, {}, b"").store
    assert not validate.check(s, 503, {}, b"").store


def test_hackertarget_quota_text_is_not_stored():
    s = _src("hackertarget")
    assert not validate.check(s, 200, {}, b"API count exceeded - Increase Quota with Membership").store
    assert not validate.check(s, 200, {}, b"error check your search parameter").store
    assert validate.check(s, 200, {}, b"a.example.com,192.0.2.1\n").store


def test_entra_unknown_tenant_is_negative():
    v = validate.check(_src("entra"), 400, {}, b'{"error": "invalid_tenant"}')
    assert v.store and v.negative


# -- store -------------------------------------------------------------------------------
def _entry(key=b"k" * 32, expires_in=60.0, body=b"x" * 5000, source="crtsh"):
    now = time.time()
    return Entry(key, source, "crt.sh", "GET https://crt.sh/", 200, [("Content-Type", "application/json")], body,
                 now, now + expires_in)


def test_lookups_are_answered_while_old_answers_are_pruned(tmp_path):
    async def run():
        st = await SQLiteStore(str(tmp_path / "c.sqlite"), prune_batch=5).open()
        try:
            await st.put(_entry())
            for n in range(200):
                await st.put(_entry(key=n.to_bytes(32, "big"), expires_in=-100))
            order = []
            pruning = asyncio.create_task(st.prune())
            pruning.add_done_callback(lambda _: order.append("pruned"))
            await asyncio.sleep(0)
            assert await st.get(b"k" * 32) is not None
            order.append("answered")
            assert await pruning == 200
            await asyncio.sleep(0)
            assert order == ["answered", "pruned"]
            plan = await st._run(lambda: st._db.execute(
                "EXPLAIN QUERY PLAN SELECT rowid FROM cache_entry WHERE source = 'a'"
                " AND expires_at <= 1 LIMIT 5").fetchall())
            assert "COVERING INDEX cache_entry_count" in plan[0][-1]
        finally:
            await st.close()

    asyncio.run(run())


def test_prune_keeps_each_source_for_its_own_time(tmp_path):
    async def run():
        st = await SQLiteStore(str(tmp_path / "c.sqlite")).open()
        try:
            for n, src in enumerate(("crtsh", "doh")):
                e = _entry(key=bytes([n]) * 32, expires_in=-50)
                e.source = src
                await st.put(e)
            assert await st.prune(keep_expired=100, keep_by_source={"doh": 10}) == 1
            assert set(await st.stats()) == {"crtsh"}
        finally:
            await st.close()

    asyncio.run(run())


def test_store_roundtrip_expiry_prune_purge(tmp_path):
    async def run():
        st = await SQLiteStore(str(tmp_path / "c.sqlite")).open()
        try:
            await st.put(_entry())
            got = await st.get(b"k" * 32)
            assert got.body == b"x" * 5000 and got.headers == [("Content-Type", "application/json")]
            # never served after expiry, whatever its age
            assert await st.get(b"k" * 32, now=time.time() + 61) is None
            await st.put(_entry(key=b"e" * 32, expires_in=-1))
            stats = await st.stats()
            assert stats["crtsh"].entries == 2 and stats["crtsh"].expired_unpruned == 1
            assert stats["crtsh"].bytes_stored < stats["crtsh"].bytes_raw  # compressed
            assert await st.prune() == 1
            assert (await st.stats())["crtsh"].entries == 1
            await st.flush_hits()
            assert (await st.get(b"k" * 32)).hits == 1
            assert await st.purge(source="crtsh") == 1
            with pytest.raises(ValueError):
                await st.purge()
        finally:
            await st.close()

    asyncio.run(run())


def test_prune_handles_many_batches(tmp_path):
    async def run():
        st = await SQLiteStore(str(tmp_path / "c.sqlite"), prune_batch=10).open()
        try:
            for i in range(35):
                await st.put(_entry(key=i.to_bytes(32, "big"), expires_in=-1, body=b"y"))
            await st.put(_entry(key=b"z" * 32, expires_in=100, body=b"y"))
            assert await st.prune() == 35
        finally:
            await st.close()

    asyncio.run(run())


# -- outbound scheduling -----------------------------------------------------------------
def _pool(n=3):
    pool = OutboundPool(config.parse({}))
    pool.ifaces = [OutIface(f"if{i}", f"127.0.0.{i + 1}", False, 1, None) for i in range(n)]
    return pool


def test_requests_rotate_across_interfaces():
    async def run():
        pool = _pool(3)
        used = []
        for _ in range(6):
            i = await pool.acquire("crt.sh", Limits(4, 0), set())
            used.append(i.name)
            await pool.release("crt.sh", i)
        assert used == ["if0", "if1", "if2", "if0", "if1", "if2"]

    asyncio.run(run())


def test_concurrency_limit_is_per_interface():
    async def run():
        pool = _pool(2)
        held = [await pool.acquire("h", Limits(1, 0), set()) for _ in range(2)]
        assert {i.name for i in held} == {"if0", "if1"}
        waiter = asyncio.create_task(pool.acquire("h", Limits(1, 0), set()))
        await asyncio.sleep(0.05)
        assert not waiter.done()
        await pool.release("h", held[1])
        got = await asyncio.wait_for(waiter, 2)
        assert got.name == "if1"

    asyncio.run(run())


def test_waiting_requests_stand_in_line():
    """Many requests waiting for one slow source: only the first looks for a slot. Each of them comparing all
    interfaces at every slot took a whole core with a few thousand waiting."""
    async def run():
        pool = _pool(20)
        looks = 0
        peek = pool._peek

        def counted(host, iface):
            nonlocal looks
            looks += 1
            return peek(host, iface)

        pool._peek = counted
        order = []

        async def one(n):
            i = await pool.acquire("slow", Limits(4, 0, total_interval=0.005), set())
            order.append(n)
            await pool.release("slow", i)

        await asyncio.gather(*(one(n) for n in range(100)))
        assert order == list(range(100))  # first come, first served
        assert looks < 100 * 20 * 3 * 3  # a few looks per request, not one per request and slot
        # the same while every slot is taken: the others do not wake up when one is released
        looks, held = 0, [await pool.acquire("full", Limits(1, 0), set()) for _ in range(20)]
        waiting = [asyncio.create_task(pool.acquire("full", Limits(1, 0), set())) for _ in range(100)]
        await asyncio.sleep(0.05)
        looks = 0
        await pool.release("full", held[0])
        await asyncio.sleep(0.05)
        assert sum(t.done() for t in waiting) == 1 and waiting[0].done()
        assert looks < 20 * 3 * 4
        for t in waiting:
            t.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)
        await pool.release("full", held[1])  # those who gave up hold nothing up
        assert (await asyncio.wait_for(pool.acquire("full", Limits(1, 0), set()), 1)).name == held[1].name

    asyncio.run(run())


def test_a_repeated_request_does_not_hold_up_the_line():
    async def run():
        pool = _pool(2)
        held = await pool.acquire("h", Limits(1, 0), set())
        other = next(i for i in pool.ifaces if i is not held)
        again = asyncio.create_task(pool.acquire("h", Limits(1, 0), {other.name}))  # can only use the held one
        await asyncio.sleep(0.02)
        assert (await asyncio.wait_for(pool.acquire("h", Limits(1, 0), set()), 0.5)) is other
        assert not again.done()
        await pool.release("h", held)
        assert (await asyncio.wait_for(again, 2)) is held

    asyncio.run(run())


def test_the_journal_is_cut_back(tmp_path):
    from sourcecache import store as st

    async def run():
        s = await SQLiteStore(str(tmp_path / "c.sqlite")).open()
        try:
            def grow():
                db = s._conn()
                db.execute("CREATE TABLE big (b BLOB)")
                db.execute("BEGIN")
                for _ in range(24):
                    db.execute("INSERT INTO big VALUES (randomblob(1048576))")
                db.execute("COMMIT")
                size = wal.stat().st_size
                db.execute("PRAGMA wal_checkpoint(RESTART)")
                db.execute("INSERT INTO big VALUES (x'00')")
                return size, wal.stat().st_size
            wal = tmp_path / "c.sqlite-wal"
            grown, after = await s._run(grow)
            assert grown > 2 * st.JOURNAL_KEEP and after <= st.JOURNAL_KEEP
        finally:
            await s.close()

    asyncio.run(run())


def test_interval_spreads_load_instead_of_waiting():
    async def run():
        pool = _pool(3)
        t0 = time.monotonic()
        names = []
        for _ in range(3):
            i = await pool.acquire("h", Limits(4, 5.0), set())
            names.append(i.name)
            await pool.release("h", i)
        assert sorted(names) == ["if0", "if1", "if2"]
        assert time.monotonic() - t0 < 1  # three interfaces: no need to wait the 5 s gap

    asyncio.run(run())


def test_resting_interfaces_are_skipped():
    async def run():
        pool = _pool(2)
        pool.rest("h", pool.ifaces[0], 60)
        i = await pool.acquire("h", Limits(4, 0), set())
        assert i.name == "if1"
        await pool.release("h", i)
        pool.rest("h", pool.ifaces[1], 30)
        with pytest.raises(AllInterfacesResting) as e:
            await pool.acquire("h", Limits(4, 0), set())
        assert 29 < e.value.retry_after <= 30
        # another host is unaffected
        assert (await pool.acquire("other", Limits(4, 0), set())).name in ("if0", "if1")

    asyncio.run(run())


def test_weights():
    async def run():
        pool = _pool(2)
        pool.ifaces[0].weight = 3
        held = [await pool.acquire("h", Limits(10, 0), set()) for _ in range(8)]
        names = [i.name for i in held]
        assert names.count("if0") == 6 and names.count("if1") == 2

    asyncio.run(run())


def test_first_requests_to_new_hosts_spread_across_interfaces():
    async def run():
        pool = _pool(5)
        for n in range(10):  # ten hosts, one request each
            iface = await pool.acquire(f"host{n}", Limits(10, 0), set())
            await pool.release(f"host{n}", iface)
        assert [i.requests for i in pool.ifaces] == [2, 2, 2, 2, 2]

    asyncio.run(run())


def test_retry_after_parsing():
    assert retry_after_seconds("120", 60) == 120
    assert retry_after_seconds(None, 60) == 60
    assert retry_after_seconds("junk", 60) == 60
    assert retry_after_seconds("999999", 60) == 3600


def test_sections_merge_key_by_key():
    c = config.parse({"whois": {"listeners": [{"listen": "127.0.0.1:4343", "server": "whois.example"}]}})
    assert c.whois_listeners and c.whois_rate_limit_patterns and c.whois_no_match_patterns
    assert c.whois_ttl == 7 * 86400


def _echo_server(answer: bytes):
    """An HTTP server that answers every request with ``answer`` (a fake checkip service)."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _ip_check_pool(url):
    from sourcecache.outbound import OutboundPool
    c = config.parse({"outbound": {"interfaces": [{"name": "a", "address": "127.0.0.1"},
                                                  {"name": "b", "address": "127.0.0.2"}],
                                   "public_ip_check": {"url": url, "enforce": True}}})
    return OutboundPool(c)


def test_unreachable_ip_echo_service_does_not_stop_startup(monkeypatch):
    from sourcecache import outbound
    from .conftest import free_port
    monkeypatch.setattr(outbound, "PUBLIC_IP_TRIES", 1)

    async def run():
        pool = _ip_check_pool(f"http://127.0.0.1:{free_port()}/")  # nothing listens
        await pool.start(check_public_ips=True)  # warns, starts
        assert all(i.observed_public_ip is None for i in pool.ifaces)
        await pool.close()

    asyncio.run(run())


def test_shared_public_ip_still_stops_startup():
    srv = _echo_server(b"203.0.113.9\n")

    async def run():
        pool = _ip_check_pool(f"http://127.0.0.1:{srv.server_address[1]}/")
        with pytest.raises(RuntimeError, match="both appear as 203.0.113.9"):
            await pool.start(check_public_ips=True)
        await pool.close()

    try:
        asyncio.run(run())
    finally:
        srv.shutdown()


def test_free_port_never_repeats(monkeypatch):
    from . import conftest
    import itertools
    real = conftest.random.randint
    # the same port drawn again after it was given; then any (21001 may be in use on this machine)
    draws = itertools.chain([21001, 21001, 21001], iter(lambda: real(20000, 32000), None))
    monkeypatch.setattr(conftest, "_given", set())
    monkeypatch.setattr(conftest.random, "randint", lambda a, b: next(draws))
    assert conftest.free_port() != conftest.free_port()


def test_no_rdap_service_for_a_tld_is_not_a_missing_domain():
    """rdap.org's 404 for a TLD without RDAP says nothing about the domain: kept like an ordinary answer."""
    rdap = next(s for s in config.parse({}).sources if s.name == "rdap_domain")
    js = {"content-type": "application/rdap+json"}
    none = b'{"rdapConformance":["rdap_level_0"],"lang":"en","errorCode":404,"title":"No RDAP service is available for this resource"}'
    missing = b'{"rdapConformance":["rdap_level_0"],"errorCode":404,"title":"Domain not found"}'
    v = validate.check(rdap, 404, js, none, "rdap.org", "/domain/example.de")
    assert v.store and not v.negative
    v = validate.check(rdap, 404, js, missing, "rdap.org", "/domain/example.de")
    assert v.store and v.negative
    v = validate.check(rdap, 404, js, none, "rdap.verisign.com", "/com/v1/domain/example.com")  # only rdap.org says this
    assert v.store and v.negative


def test_only_sources_are_answered():
    c = config.parse({})
    for host, path in [("rdap.verisign.com", "/com/v1/domain/example.com"), ("opensrs.rdap.tucows.com", "/domain/x.com"),
                       ("rdap.arin.net", "/registry/ip/8.8.8.8"), ("rdap.arin.net", "/registry/entity/GOGL"),
                       ("ccrdap.twnic.tw", "/tw/domain/x.tw"), ("crt.sh", "/anything"), ("rdap.org", "/")]:
        assert c.intercepts(host) and c.is_source_request(host, path), host
    for host in ("cardapplication.com", "fordapprenticeships.co.uk", "boardapp.example", "www.example.com"):
        assert not c.intercepts(host), host  # ordinary sites, two of them once taken for RDAP servers
    assert not c.is_source_request("rdap.example.com", "/")
    with pytest.raises(config.ConfigError, match="sources only"):
        config.parse({"passthrough": "direct"})
    assert config.parse({"passthrough": "reject"})


def test_expired_answers_are_kept_per_source(tmp_path):
    """A source's own stale_for (HackerTarget: 60 days, for domainfinder's cache-only re-runs) keeps its
    expired answers longer; the others go after cache.stale_for."""
    import asyncio

    from sourcecache.store import Entry, SQLiteStore

    async def t():
        st = await SQLiteStore(str(tmp_path / "c.sqlite")).open()
        now, day = 1_800_000_000.0, 86400
        for name in ("hackertarget", "crtsh"):
            await st.put(Entry(key=name.encode(), source=name, host="h", request="r", status=200, headers=[],
                               body=b"x", fetched_at=now - 50 * day, expires_at=now - 40 * day, negative=False))
        assert await st.prune(now=now, keep_expired=30 * day, keep_by_source={"hackertarget": 60 * day}) == 1
        assert await st.get(b"hackertarget", now=now, stale_for=60 * day) is not None
        assert await st.get(b"crtsh", now=now, stale_for=90 * day) is None
        await st.close()

    asyncio.run(t())


def test_tls_contexts_are_kept_least_recently_used_first(tmp_path, monkeypatch):
    """The web port meets thousands of sites: the contexts kept are the ones still in use."""
    from sourcecache import certs

    certs.create_ca(tmp_path / "ca.pem", tmp_path / "ca.key")
    a = certs.Authority(tmp_path / "ca.pem", tmp_path / "ca.key")
    monkeypatch.setattr(certs, "LEAF_CACHE", 2)
    first = a.context_for("a.example")
    a.context_for("b.example")
    assert a.context_for("a.example") is first  # used again: now the most recent
    a.context_for("c.example")  # drops b, the least recently used
    assert set(a._contexts) == {"a.example", "c.example"}


def test_a_url_httpx_will_not_send_and_a_tls_failure_are_errors_not_crashes(monkeypatch):
    """Both reached the tool as 'internal error' (Dec 17, 18): now ordinary errors, 400 and 502."""
    import asyncio
    import ssl

    import httpx

    from sourcecache import outbound
    from sourcecache.config import Limits

    c = config.parse({"outbound": {"interfaces": [{"name": "lo0", "address": "127.0.0.1"}],
                                   "public_ip_check": {"url": None}}})

    async def t():
        pool = outbound.OutboundPool(c)
        await pool.start()
        try:
            for exc, status in ((httpx.InvalidURL("For absolute URLs, path must be empty or begin with '/'"), 400),
                                (ssl.SSLError(1, "tlsv13 alert certificate required"), 502)):
                async def send(*a, _e=exc, **k):
                    raise _e
                monkeypatch.setattr(pool, "_send", send)
                try:
                    await pool.request("GET", "https://site.example/x", [], None, Limits())
                except outbound.UpstreamError as e:
                    assert e.status == status
                else:
                    raise AssertionError("no error")
        finally:
            await pool.close()

    asyncio.run(t())


def test_registrar_rdap_servers_without_rdap_in_their_names():
    """CSC's and Alibaba's registrar RDAP servers are named by registries' RDAP answers; only their RDAP
    paths are a source (whois.aliyun.com also serves ordinary web pages)."""
    from sourcecache.config import load
    c = load(None)
    assert c.source_for("apis.cscglobal.com", "/dbs/rdap-api/v1/domain/EXAMPLE.COM").name == "rdap_registrar"
    assert c.source_for("whois.aliyun.com", "/rdap/domain/example.cn").name == "rdap_registrar"
    assert c.source_for("whois.aliyun.com", "/whois/domain/example.cn") is None
    assert c.source_for("rdap.cscglobal.com", "/dbs/rdap-api/v1/domain/EXAMPLE.COM").name == "rdap_domain"


def test_expired_copies_are_kept_until_90_days_old():
    """Owner, Dec 22: keep the fallback copy up to 90 days. Each source keeps an expired answer 90 days
    minus its own lifetime after expiry; DNS keeps its RFC 8767 day; an explicit time still wins."""
    from sourcecache.config import load, parse, keep_by_source
    day = 86400.0
    c = load(None)
    by = {s.name: s for s in c.sources}
    assert c.keep_for == 90 * day
    assert by["crtsh"].stale_for == 87 * day and by["rdap_domain"].stale_for == 87 * day
    assert by["hackertarget"].stale_for == 83 * day and by["doh"].stale_for == 89 * day
    assert c.web.stale_for == 60 * day and c.stale_for == 83 * day  # web pages live 30d; WHOIS 7d
    assert c.dns_stale_for == day
    for s in c.sources:
        if s.name.startswith("prospeo"):  # people's names and addresses: gone when they expire
            assert s.stale_for == 0
            continue
        assert s.ttl + s.stale_for == 90 * day
    old = parse({"cache": {"stale_for": "30d"}})  # one time after expiry for all, as before
    assert old.keep_for is None and old.stale_for == 30 * day and old.sources[0].stale_for is None
    own = parse({"web": {"stale_for": "7d"}})
    assert own.web.stale_for == 7 * day


def test_dns_answers_are_not_kept_longer_than_they_can_stand_in():
    from sourcecache.config import load, keep_by_source
    own = keep_by_source(load(None))
    assert own["dns_lookup"] == own["dns_direct"] == own["dns"] == 86400.0 and own["crtsh"] == 87 * 86400.0


def test_rdap_servers_are_learned_from_registry_answers_and_the_bootstrap_file():
    """Dec 22: 13 registrars' RDAP servers named by registries' answers (cart-before.porkbun.horse,
    www.webnames.ca, ...) were refused as "not a source" and asked directly, uncached."""
    import json
    from sourcecache.rdapbases import RdapBases, REGISTRAR, REGISTRY
    b = RdapBases()
    answer = {"links": [
        {"rel": "self", "href": "https://rdap.verisign.com/com/v1/domain/X.COM"},
        {"rel": "related", "type": "application/rdap+json", "href": "https://cart-before.porkbun.horse/rdap/domain/x.com"},
        {"rel": "related", "type": "application/rdap+json", "href": "https://registrar.zdnsgtld.com/domain/X.COM"},
        {"rel": "related", "type": "application/rdap+json", "href": "https://127.0.0.1/rdap/domain/x.com"},
        {"rel": "related", "type": "text/html", "href": "https://www.example-registrar.com/whois/x.com"},
        {"rel": "related", "href": "http://plain.example/rdap/domain/x.com"}]}
    assert b.learn(json.dumps(answer).encode()) == 2
    assert b.kind("cart-before.porkbun.horse", "/rdap/domain/other.com") == REGISTRAR
    assert b.kind("cart-before.porkbun.horse", "/rdap/entity/123") == REGISTRAR
    assert b.kind("cart-before.porkbun.horse", "/shop/cart") is None  # its website is not a source
    assert b.kind("registrar.zdnsgtld.com", "/domain/Y.COM") == REGISTRAR
    assert not b.has_host("127.0.0.1") and not b.has_host("www.example-registrar.com")
    boot = {"services": [[["na"], ["https://keetmans.omadhina.co.na/"]], [["sr"], ["https://whois.sr/rdap/"]]]}
    assert b.learn(json.dumps(boot).encode(), bootstrap=True) == 2
    assert b.kind("whois.sr", "/rdap/domain/x.sr") == REGISTRY and b.kind("whois.sr", "/") is None
    again = RdapBases()
    again.load(b.dump())
    assert again.kind("keetmans.omadhina.co.na", "/domain/x.na") == REGISTRY and len(again) == 4
    assert b.learn(b"not json") == 0


def test_a_paid_sources_key_is_stripped_from_the_cache_key():
    from sourcecache import keys
    assert keys.strip_params("ip=1.2.3.4&apikey=SECRET&output=json", ("apikey",)) == "ip=1.2.3.4&output=json"
    assert keys.strip_params("q=x&timestamp=T&signature=S&api_username=u", ("api_username", "timestamp",
                                                                            "signature")) == "q=x"
    assert not keys.has_credentials([("APIKEY", "s")], "", key_headers=("apikey",))
    assert keys.has_credentials([("Authorization", "Bearer s")], "", key_headers=("apikey",))  # another credential
    assert keys.has_credentials([], "token=s", key_params=("apikey",))
    a = keys.strip_json(b'{"apiKey": "ONE", "mode": "purchase", "searchType": "current"}', ("apiKey",))
    b = keys.strip_json(b'{"searchType":"current","mode":"purchase","apiKey":"TWO"}', ("apiKey",))
    assert a == b and b"apiKey" not in a
    assert keys.strip_json(b"[1]", ("apiKey",)) is None and keys.strip_json(b"x", ("apiKey",)) is None


def test_the_refresh_override_is_read_from_headers_and_dns():
    import time
    import dns.message
    from sourcecache import fresh
    now = time.time()
    assert fresh.from_headers([("Accept", "x")]) is None
    assert fresh.from_headers([("Cache-Control", "only-if-cached")]) is None
    assert abs(fresh.from_headers([("Cache-Control", "no-cache")]) - now) < 5
    assert abs(fresh.from_headers([("cache-control", "max-age=3600")]) - (now - 3600)) < 5
    assert fresh.from_headers([(fresh.HEADER, "1766400000")]) == 1766400000.0
    assert fresh.from_headers([(fresh.HEADER, "2026-12-22T18:00:00Z")]) == 1797962400.0
    assert fresh.from_headers([(fresh.HEADER, "4102444800")]) <= time.time() + 1  # never in the future
    assert fresh.from_headers([(fresh.HEADER, "soon")]) is None
    q = dns.message.make_query("example.com", "A", use_edns=0, options=[fresh.dns_option(1766400000)])
    assert fresh.from_dns(dns.message.from_wire(q.to_wire())) == 1766400000.0
    assert fresh.from_dns(dns.message.make_query("example.com", "A")) is None
    class E:
        fetched_at = 100.0
    assert fresh.outdated(E(), 200.0) and not fresh.outdated(E(), 50.0) and not fresh.outdated(E(), None)
    assert not fresh.outdated(None, 200.0)


def test_grepapp_mcp_failures_inside_a_200_are_recognized():
    """grep.app's MCP endpoint answers 200 for everything; its rate limit came as a JSON parse error (27 Dec 2026)."""
    src = next(s for s in config.parse({}).sources if s.name == "grepapp_mcp")
    limited = (r"""data: {"result":{"content":[{"type":"text","text":"Unexpected token 'T', \"Too Many R\"... is not """
               r"""valid JSON"}],"isError":true},"jsonrpc":"2.0","id":3}""")
    # found code that itself talks about errors and rate limits is an answer
    found = (r"""data: {"result":{"content":[{"type":"text","text":"Repository: a/b\n{\"isError\":true} """
             r"""{\"error\": {}} \"text\":\"Too Many Requests\""}]},"jsonrpc":"2.0","id":3}""")
    failed = 'data: {"jsonrpc":"2.0","error":{"code":-32602,"message":"Invalid arguments"},"id":3}'
    none = 'data: {"result":{"content":[{"type":"text","text":"No results found for your query."}]},"id":3}'
    hit = lambda pats, s: any(p.search(s if isinstance(s, str) else s) for p in pats)
    assert src.cache_post and src.matches("mcp.grep.app", "/")
    assert [hit(src.reject_body, s) for s in (limited, found, failed, none)] == [True, False, True, False]
    assert [hit(src.rate_limit_body, s) for s in (limited, found, failed, none)] == [True, False, False, False]


def test_hypermass_sources_with_keys_keep_them_out_of_the_cache():
    from sourcecache import keys
    from sourcecache.config import load

    cfg = load(None)
    for host, path, query, headers, name in (
        ("otx.alienvault.com", "/api/v1/indicators/domain/example.com/passive_dns", "", [("X-OTX-API-KEY", "k")], "alienvault"),
        ("urlscan.io", "/api/v1/search/", "q=domain%3Aexample.com", [("API-Key", "k")], "urlscan"),
        ("api.dnsdumpster.com", "/domain/example.com", "", [("X-API-Key", "k")], "dnsdumpster"),
        ("zonecruncher.com", "/api/v1/subdomains", "q=example.com&token=SECRET&tsfield=last_seen&start=17", [], "zetalytics"),
        ("api.prospeo.io", "/search-person", "", [("X-KEY", "k")], "prospeo"),
        ("api.prospeo.io", "/account-information", "", [("X-KEY", "k")], "prospeo_account"),
    ):
        src = cfg.source_for(host, path)
        assert src is not None and src.name == name and src.max_tries == 1
        assert not keys.has_credentials(headers, query, src.key_headers, src.key_params)
        assert "SECRET" not in keys.strip_params(query, src.key_params)
    # not loaded by hypermass: refused by the proxy, like any other unknown host
    for host in ("web.archive.org", "html.duckduckgo.com", "www.ask.com", "public-dns.info",
                 "dnsrepo.noc.org"):
        assert cfg.source_for(host, "/") is None
    zeta = cfg.source_for("zonecruncher.com", "/api/v1/subdomains")
    a, b = (keys.strip_params(f"q=example.com&token=x&tsfield=last_seen&start={n}", zeta.key_params) for n in (1, 2))
    assert a == b and "example.com" in a  # its start time moves every second
    assert cfg.source_for("api.prospeo.io", "/account-information").ttl <= 1  # credits left: always current


def test_key_id_tells_keys_apart_and_never_shows_them():
    from sourcecache.keys import key_id
    a = key_id([("X-Key", "secret-one")], "", key_headers=("x-key",))
    assert a and a != key_id([("X-Key", "secret-two")], "", key_headers=("x-key",)) and "secret" not in a and len(a) == 6
    assert key_id([("Accept", "*/*"), ("Cookie", "s=1")], "q=example.com") is None
    # what changes with every request (a date, a signature) does not make a new key
    p = ("token", "start")
    assert key_id([], "token=t&start=1&q=a", key_params=p) == key_id([], "token=t&start=2&q=b", key_params=p) is not None
    assert key_id([], "", b'{"apiKey": "k", "q": "a"}', key_json=("apiKey",)) == key_id([], "", b'{"q": "b", "apiKey": "k"}', key_json=("apiKey",))


TERMS = ("\r\nTerms of Use: Queries to the Whois services are throttled. If too many queries are received from a single IP "
         "address within a specified time, the service will begin to reject further queries.\r\n")


@pytest.mark.parametrize("query, reply, limited", [
    # answers whose terms of use mention query limits
    ("nic.io", "Domain Name: nic.io\r\nCreation Date: 2003-09-15T11:13:53Z\r\n" + TERMS, False),
    ("domain NIC.IO", "Domain Name: nic.io\r\nCreation Date: 2003-09-15T11:13:53Z\r\n" + TERMS, False),
    ("bbc.co.uk", "\r\n    Domain name:\r\n        bbc.co.uk\r\n\r\n    Relevant dates:\r\n"
                  "        Registered on: before Aug-1996\r\n        Expiry date:  13-Dec-2034\r\n\r\n"
                  "exceeding query rate or volume limits\r\n", False),
    ("free.io", "Domain not found.\r\n>>> Last update of WHOIS database: 2026-12-29T01:42:13Z <<<\r\n" + TERMS, False),
    ("free.co.uk", '\r\n    No match for "free.co.uk".\r\n\r\nexceeding query rate or volume limits\r\n', False),
    # refusals, also those that repeat the question or carry a date
    ("nic.io", "Too many queries. Try again later.\r\n", True),
    ("nic.io", TERMS, True),
    ("nic.io", "Domain Name: nic.io\r\nQuery rate limit exceeded.\r\n", True),
    ("nic.io", "2026-12-29 01:42: quota exceeded for nic.io, access restricted\r\n", True),
    ("nic.io", "Query rate limit exceeded.\r\nNo match for nic.io\r\n", True),
    ("nic.io", "Domain Name: other.io\r\nCreation Date: 2003-09-15T11:13:53Z\r\n" + TERMS, True),
])
def test_whois_answers_are_told_from_refusals(query, reply, limited):
    from sourcecache.whois import WhoisServer

    w = WhoisServer(config.load(None), None, None)
    assert w._rate_limited(reply, query) is limited


def test_counting_the_stored_answers_does_not_hold_up_lookups(tmp_path):
    """/stats goes through every stored answer: seconds on a large database. The lookups have a thread of their own."""
    import threading

    from sourcecache.store import SQLiteStore

    async def go_():
        store = await SQLiteStore(str(tmp_path / "s.sqlite")).open()
        started, go = threading.Event(), threading.Event()
        pool = getattr(store, "_report_pool", store._pool)
        pool.submit(lambda: (started.set(), go.wait(10)))  # a report that takes long
        try:
            assert await asyncio.to_thread(started.wait, 5)
            report = asyncio.create_task(store.stats())
            refused = asyncio.create_task(store.refusals(0))
            await asyncio.sleep(0.05)
            assert await asyncio.wait_for(store.get(b"k" * 32), 3) is None
            assert not report.done() and not refused.done()
        finally:
            go.set()
        assert await report == {} and await refused == []
        await store.close()
    asyncio.run(go_())


def test_start_up_and_clean_up_do_not_read_whole_tables(tmp_path):
    """With a cold disk cache, reading every row of these tables took minutes (hundreds of thousands of rows)."""
    import sqlite3

    from sourcecache.store import SQLiteStore

    async def create():
        await (await SQLiteStore(str(tmp_path / "s.sqlite")).open()).close()
    asyncio.run(create())
    db = sqlite3.connect(tmp_path / "s.sqlite")

    def plan(sql):
        return " ".join(r[3] for r in db.execute("EXPLAIN QUERY PLAN " + sql, (1.0,)))
    for table, column in (("availability", "available_at"), ("outcome", "slot"), ("last_use", "at")):
        assert plan(f"DELETE FROM {table} WHERE {column} < ?").startswith("SEARCH")
    assert "SEARCH" in plan("SELECT host, ip_key, interface, source, available_at, reason, updated_at"
                            " FROM availability WHERE available_at > ?")


def test_the_rotation_history_does_not_delay_the_start(tmp_path, monkeypatch):
    """Slow to read when the machine has just started: sourcecache must answer meanwhile, and use it once read."""
    from sourcecache import app as app_module, certs
    from sourcecache.store import SQLiteStore

    async def go():
        read = asyncio.Event()

        async def slow(self):
            await read.wait()
            return [("h.example", "interface:default", 1.0)]
        monkeypatch.setattr(SQLiteStore, "last_use", slow)
        monkeypatch.setattr(app_module, "ROTATION_WAIT", 0.05, raising=False)
        c = config.load(None)
        c.database, c.ca_cert, c.ca_key = str(tmp_path / "s.sqlite"), tmp_path / "ca.pem", tmp_path / "ca.key"
        c.proxy_listen = c.tls_listen = c.web_listen = None
        c.admin_listen, c.dns_listeners, c.whois_listeners = ("127.0.0.1", 0), [], []
        certs.create_ca(c.ca_cert, c.ca_key)
        a = app_module.App(c, check_public_ips=False)
        try:
            await asyncio.wait_for(a.start(), 5)
            assert ("h.example", "default") not in a.pool._state
            read.set()
            await asyncio.sleep(0.05)
            assert ("h.example", "default") in a.pool._state
        finally:
            await a.stop()
    asyncio.run(go())


def test_stats_does_not_hold_up_lookups(tmp_path, monkeypatch):
    """What /stats says about each host's behaviour takes seconds to work out on a busy cache; meanwhile no lookup
    was answered. It is done beside the event loop, and kept for a while."""
    from sourcecache import learn as learn_module
    from sourcecache import service as service_module
    from sourcecache.outbound import OutboundPool

    async def run():
        st = await SQLiteStore(str(tmp_path / "c.sqlite")).open()
        c = config.load(None)
        svc = service_module.CacheService(c, st, OutboundPool(c))
        calls = []

        def slow(rows, began, resets):
            calls.append(1)
            time.sleep(0.4)
            return {"n": len(calls)}

        monkeypatch.setattr(learn_module, "learn", slow)
        monkeypatch.setattr(service_module, "LEARN_WAIT", 0.1, raising=False)
        longest, last, stop = 0.0, time.monotonic(), False

        async def beat():
            nonlocal longest, last
            while not stop:
                await asyncio.sleep(0.01)
                now = time.monotonic()
                longest, last = max(longest, now - last), now

        b = asyncio.create_task(beat())
        first = await svc.stats()
        await asyncio.sleep(0.03)
        assert longest < 0.25  # the event loop went on
        assert first["learned"] == {}  # not known yet: /stats does not wait for it
        await asyncio.sleep(0.5)
        assert (await svc.stats())["learned"] == {"n": 1}
        assert (await svc.stats())["learned"] == {"n": 1} and len(calls) == 1  # kept: 50 times what it took
        stop = True
        await b
        await st.close()

    asyncio.run(run())


def test_counting_the_answers_reads_only_the_index(tmp_path):
    async def run():
        st = await SQLiteStore(str(tmp_path / "c.sqlite")).open()
        plan = await st._run(lambda: st._conn().execute(
            "EXPLAIN QUERY PLAN SELECT source, COUNT(*), SUM(LENGTH(body)), SUM(size), 0, SUM(expires_at <= 1)"
            " FROM cache_entry GROUP BY source").fetchall())
        assert "cache_entry_count" in plan[0][-1]
        await st.close()

    asyncio.run(run())


def test_stats_asked_again_meanwhile_is_counted_once(tmp_path):
    """A caller that gives up and asks again must not start another count: they piled up for minutes."""
    from sourcecache.outbound import OutboundPool
    from sourcecache.service import CacheService
    from sourcecache.store import SQLiteStore

    async def go():
        c = config.load(None)
        st = await SQLiteStore(str(tmp_path / "s.sqlite")).open()
        svc = CacheService(c, st, OutboundPool(c))
        counts, finish = [], asyncio.Event()

        async def count(hits=True):
            counts.append(1)
            await finish.wait()
            return {}
        st.stats = count
        try:
            for _ in range(5):
                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(svc.stats(), 0.02)
            last = asyncio.create_task(svc.stats())
            await asyncio.sleep(0)
            finish.set()
            assert "sources" in await last and len(counts) == 1
            await svc.stats()
            assert len(counts) == 2  # a later question is counted afresh
        finally:
            await st.close()
    asyncio.run(go())


def test_wikidata_hosts_share_one_pace():
    """The query service's new address must not get a pace, or a pause after a refusal, of its own."""
    c = config.parse({})
    hosts = {"query-next.wikidata.org", "query.wikidata.org", "www.wikidata.org"}
    assert set(next(g for g in c.shared_limits if g.name == "wikidata").hosts) == hosts
    assert set(next(s for s in c.sources if s.name == "wikidata").hosts) == hosts


def test_a_contact_must_be_an_address():
    """An unevaluated "$(grep '...@...' file)" reached Wikimedia as our contact."""
    from sourcecache.service import upstream_headers
    src = config.Source(name="wikidata", hosts=["query.wikidata.org"], user_agent="Acme ops@example.com")

    def sent(ua):
        return dict(upstream_headers(src, [("User-Agent", ua)]))["User-Agent"]

    broken = "tool/1.0 ($(grep -o '[A-Za-z0-9._%+-]*@[A-Za-z0-9.-]*' settings.yaml | head -1))"
    assert sent(broken) == f"{broken} (Acme ops@example.com)"
    for good in ("tool/1.0 (me@example.org)", "tool/1.0 (+https://example.org/bot)", "tool/1.0 (www.example.org)"):
        assert sent(good) == good
