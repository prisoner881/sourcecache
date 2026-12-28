"""Live tests for the remaining sources, negative caching, DoH POST and WHOIS.

Some sources are scraped or run by volunteers and often refuse or fail
(403, 429, 5xx, timeouts). For those the test checks the contract that matters
when they do: the refusal is never cached. It is then skipped with the
upstream's status, so the summary shows which sources were unavailable.
"""

import os
import socket
import time

import dns.message
import dns.rdatatype
import httpx
import pytest

from .test_live import get, miss_then_hit, state

pytestmark = pytest.mark.live

# Public APIs that should answer: a failure here is worth looking at.
STABLE = [
    ("https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names",
     "certspotter"),
    ("https://raw.githubusercontent.com/ipverse/asn-ip/master/as/15169/aggregated.json", "ipverse"),
    ("https://login.microsoftonline.com/microsoft.com/.well-known/openid-configuration", "entra"),
    ("https://api.fdic.gov/banks/institutions?filters=CERT:3511&fields=NAME&limit=1", "fdic"),
    ("https://projects.propublica.org/nonprofits/api/v2/search.json?q=red%20cross", "propublica"),
    ("https://data.brreg.no/enhetsregisteret/api/enheter/923609016", "brreg"),
    ("https://api.brokercheck.finra.org/search/firm?query=goldman&nrows=1&start=0&wt=json", "brokercheck"),
    # structurefinder's CMS "All Owners" (hospital) dataset, one small page
    ("https://data.cms.gov/data-api/v1/dataset/029c119f-f79c-49be-9100-344d31d10344/data?size=5", "cms"),
    # structurefinder's FCC ULS ownership file (about 7 MB)
    ("https://data.fcc.gov/download/pub/uls/complete/owner.zip", "fcc_uls"),
]

# Big downloads structurefinder makes; opt-in with SOURCECACHE_TEST_LARGE=1.
LARGE = [
    ("https://apps.irs.gov/pub/epostcard/990/xml/2025/index_2025.csv", "irs990"),                # ~93 MB
    ("https://s3.us-west-2.amazonaws.com/pudl.catalyst.coop/stable/ferc1_xbrl.sqlite.zip", "pudl"),  # ~250 MB
]

# Scraped or volunteer-run: may refuse automated clients or be down.
FRAGILE = [
    ("https://ip.thc.org/api/v1/subdomains/download?domain=example.com&limit=10", "thc"),
    ("https://rapiddns.io/subdomain/example.com?full=1", "rapiddns"),
    ("https://api.subdomain.center/?domain=example.com", "subdomain_center"),
    ("https://index.commoncrawl.org/collinfo.json", "commoncrawl"),
    ("https://dnshistory.org/subdomains/1/example.com", "dnshistory"),
    ("http://www.sitedossier.com/parentdomain/iana.org", "sitedossier"),
    # one call of HackerTarget's small free daily quota per run; quota replies are not cached
    ("https://api.hackertarget.com/hostsearch/?q=example.com", "hackertarget"),
]


@pytest.mark.parametrize("url,source", STABLE, ids=[s for _, s in STABLE])
def test_stable_source(live, url, source):
    miss_then_hit(live, url, source, 200)


@pytest.mark.skipif(os.environ.get("SOURCECACHE_TEST_LARGE") != "1",
                    reason="large download: set SOURCECACHE_TEST_LARGE=1")
@pytest.mark.parametrize("url,source", LARGE, ids=[s for _, s in LARGE])
def test_large_download(live, url, source):
    r = miss_then_hit(live, url, source, 200)
    assert len(r.content) > 1_000_000


@pytest.mark.parametrize("url,source", FRAGILE, ids=[s for _, s in FRAGILE])
def test_fragile_source_is_cached_or_its_refusal_is_not(live, url, source):
    live.purge_url(url)  # this test is about what the source answers now
    try:
        r1 = get(live, url, tries=1)
    except httpx.TimeoutException:
        pytest.skip(f"{source}: upstream timed out")
    if r1.status_code == 200 and state(r1) in ("MISS", "HIT"):
        r2 = get(live, url, tries=1)
        refused = live.stats()["sources"][source]["not_stored"]
        if state(r2) != "HIT" and any(k.startswith("error text in body") for k in refused):
            pytest.skip(f"{source}: upstream answered 200 with an error message ({refused}); not cached")
        assert r2.headers.get("x-source-cache") == f"HIT; source={source}", r2.headers.get("x-source-cache")
        return
    if 300 <= r1.status_code < 400:
        r2 = get(live, url, tries=1)
        refused = live.stats()["sources"][source]["not_stored"]
        if state(r2) == "HIT":
            assert not any("home page" in k for k in refused)
            return  # a real redirect, cached like an answer
        assert any("home page" in k for k in refused), (r1.headers.get("location"), refused)
        home = live.client.get(r1.headers.get("location") or url, follow_redirects=False)
        if "hiatus" in home.text.lower() or "maintenance" in home.text.lower():
            pytest.skip(f"{source}: the site is offline (its home page says it is on hiatus or in maintenance)")
        pytest.skip(f"{source}: redirected to its home page ({r1.headers.get('location')}); not cached")
    before = live.stats()["sources"].get(source, {})
    r2 = get(live, url, tries=1)
    assert state(r2) != "HIT", f"{source}: a {r1.status_code} answer was served from the cache"
    after = live.stats()["sources"][source]
    assert after.get("hits", 0) == before.get("hits", 0)
    pytest.skip(f"{source}: upstream answered {r1.status_code} ({state(r1)}); not cached, as it should be")


def lifetime_of(live, source, like):
    rows = live.sql("SELECT negative, expires_at - fetched_at FROM cache_entry WHERE source = ? AND request LIKE ?",
                    source, like)
    assert len(rows) == 1, rows
    return rows[0]


def test_unknown_entra_tenant_is_a_negative_answer(live):
    url = "https://login.microsoftonline.com/no-such-tenant-zz9x.com/.well-known/openid-configuration"
    miss_then_hit(live, url, "entra", 400, fresh=True)
    negative, lifetime = lifetime_of(live, "entra", "%no-such-tenant%")
    assert negative == 1 and lifetime <= 3600 + 1


def test_unregistered_domain_rdap_404_is_a_negative_answer(live):
    url = "https://rdap.verisign.com/com/v1/domain/no-such-domain-zz9x.com"
    miss_then_hit(live, url, "rdap_domain", 404, fresh=True)
    negative, lifetime = lifetime_of(live, "rdap_domain", "%no-such-domain-zz9x%")
    assert negative == 1 and lifetime <= 3600 + 1


def test_cloudflare_doh_json(live):
    miss_then_hit(live, "https://cloudflare-dns.com/dns-query?name=example.org&type=A", "doh", 200,
                  headers={"Accept": "application/dns-json"})


def test_grepapp_official_endpoint(live):
    """grep.app's interface for programs. (The website's own search address turns programs away.)"""
    q = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "searchGitHub", "arguments": {"query": "@example.com", "path": "CODEOWNERS"}}}
    h = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-03-26"}
    r1 = live.client.post("https://mcp.grep.app/", json=q, headers=h)
    r2 = live.client.post("https://mcp.grep.app/", json=q, headers=h) if state(r1) in ("MISS", "HIT") else None
    if r1.status_code != 200 or '"isError":true' in r1.text:
        assert state(r1) != "HIT"
        pytest.skip(f"grepapp_mcp: upstream refused or failed ({r1.status_code}); not cached, as it should be")
    assert '"content"' in r1.text, r1.text[:200]
    assert r2.headers["x-source-cache"] == "HIT; source=grepapp_mcp" and r2.content == r1.content


def test_doh_post_is_cached_and_carries_each_callers_id(live):
    from sourcecache import keys
    q0 = dns.message.make_query("example.net", "A")
    live.purge_key(keys.doh_post_key(keys.normalize("https", "dns.google", None, "/dns-query", ""), q0.to_wire()))
    ids = []
    states = []
    for qid in (1111, 2222):
        q = dns.message.make_query("example.net", "A")
        q.id = qid
        r = live.client.post("https://dns.google/dns-query", content=q.to_wire(),
                             headers={"Content-Type": "application/dns-message",
                                      "Accept": "application/dns-message"})
        assert r.status_code == 200, r.text[:200]
        ans = dns.message.from_wire(r.content)
        assert any(rr.rdtype == dns.rdatatype.A for rr in ans.answer)
        ids.append(ans.id)
        states.append(state(r))
    assert ids == [1111, 2222]
    assert states == ["MISS", "HIT"], states


def whois(port, query, timeout=60):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(query.encode() + b"\r\n")
        chunks = []
        while chunk := s.recv(65536):
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def _forget_whois(live, query):
    from sourcecache import keys
    live.purge_key(keys.whois_key("whois.verisign-grs.com", query))


def test_whois_listener_caches(live):
    _forget_whois(live, "example.com")
    before = live.stats()["sources"].get("whois", {"hits": 0, "misses": 0})
    t0 = time.monotonic()
    first = whois(live.whois_port, "example.com")
    second = whois(live.whois_port, "example.com")
    assert "EXAMPLE.COM" in first.upper() and "registrar" in first.lower(), first[:300]
    assert second == first
    after = live.stats()["sources"]["whois"]
    assert after["misses"] - before["misses"] == 1, after
    assert after["hits"] - before["hits"] == 1, after
    assert time.monotonic() - t0 < 60


def test_whois_no_match_is_a_negative_answer(live):
    _forget_whois(live, "no-such-domain-zz9x.com")
    first = whois(live.whois_port, "no-such-domain-zz9x.com")
    assert "no match" in first.lower(), first[:300]
    assert whois(live.whois_port, "no-such-domain-zz9x.com") == first
    negative, lifetime = lifetime_of(live, "whois", "%no-such-domain-zz9x%")
    assert negative == 1 and lifetime <= 3600 + 1


def test_concurrent_identical_requests_share_one_fetch(live):
    from concurrent.futures import ThreadPoolExecutor
    url = f"https://dns.google/resolve?name=example.org&type=AAAA&cd=false&nonce={time.time_ns()}"
    before = live.stats()["sources"].get("doh", {"upstream": 0})
    with ThreadPoolExecutor(6) as ex:
        rs = list(ex.map(lambda _: live.client.get(url), range(6)))
    assert all(r.status_code == 200 for r in rs)
    assert len({r.content for r in rs}) == 1
    after = live.stats()["sources"]["doh"]
    assert after["upstream"] - before["upstream"] == 1, (before, after)
    assert sorted(state(r) for r in rs).count("MISS") == 1, [state(r) for r in rs]


def test_requests_to_one_host_spread_over_every_interface(live):
    """Load balancing: a burst of distinct queries to one host uses every configured interface."""
    ifaces = [i.name for i in live.config.interfaces]
    if len(ifaces) < 2:
        pytest.skip("one outbound interface: nothing to balance")
    start = {i["name"]: i for i in live.stats()["interfaces"]}
    before = {name: i["requests"] for name, i in start.items()}
    tag = time.time_ns()
    for n in range(3 * len(ifaces)):
        r = live.client.get(f"https://dns.google/resolve?name=lb{n}-{tag}.example.com&type=A")
        assert r.status_code == 200, r.text[:200]
    end = {i["name"]: i for i in live.stats()["interfaces"]}
    after = {name: i["requests"] for name, i in end.items()}
    used = {name: after[name] - before.get(name, 0) for name in ifaces}
    # an interface whose connection failed rests for the host, as it should: not used again here
    failed = {name for name in ifaces if end[name]["errors"] > start[name]["errors"]}
    assert len(failed) <= max(1, len(ifaces) // 10), failed
    low = {name: n for name, n in used.items() if n < 2 and name not in failed}
    assert not low, low


# -- crt.sh: database first, web API as fallback --------------------------------------

def _crtsh_twice(live, url):
    """The same request answered by crt.sh's web API (database paused) and by its database."""
    from sourcecache import keys
    from urllib.parse import urlsplit
    svc = live.app.service
    parts = urlsplit(url)
    key = keys.http_key(keys.normalize(parts.scheme, parts.hostname, parts.port, parts.path or "/", parts.query))

    def purge():
        live.call(live.app.store.purge(key=key))

    purge()
    svc.crtsh.paused_until = time.monotonic() + 3600
    try:
        api = get(live, url, tries=2)
    except httpx.TimeoutException:
        pytest.skip("crt.sh web API did not answer in time")  # crt.sh's own slowness, not sourcecache's
    finally:
        svc.crtsh.paused_until = 0
    purge()
    db = get(live, url, tries=1)
    return api, db


@pytest.mark.parametrize("url", [
    "https://crt.sh/?q=example.com&output=json",
    "https://crt.sh/?q=%25.example.org&output=json&exclude=expired",
    "https://crt.sh/?q=example.net&output=json&deduplicate=Y",
], ids=["q", "q-current", "q-dedup"])
def test_crtsh_database_answers_exactly_like_the_web_api(live, url):
    api, db = _crtsh_twice(live, url)
    if db.headers.get("x-crtsh-route") != "database":
        pytest.skip(f"crt.sh database unavailable: {live.app.service.crtsh.stats()['fallbacks']}")
    assert db.status_code == 200 and state(db) == "MISS"
    if api.status_code != 200 or "json" not in api.headers.get("content-type", ""):
        pytest.skip(f"crt.sh web API answered {api.status_code}; database answered {len(db.json())} rows")
    a, d = api.json(), db.json()
    # The same certificates, the same fields. crt.sh's web front end can serve an older copy of a
    # search, so the database may also hold certificates logged since: only newer IDs may be extra.
    ids_a, ids_d = {r["id"] for r in a}, {r["id"] for r in d}
    missing = ids_a - ids_d
    assert len(missing) <= max(2, len(ids_a) // 100), ("web API rows missing from the database", sorted(missing)[:10])
    newer = ids_d - ids_a
    assert all(i > min(ids_a, default=0) for i in newer), ("older certificates only in the database", sorted(newer)[:10])
    if newer:
        print(f"database has {len(newer)} certificate(s) newer than the web API's copy: {sorted(newer)[:5]}")
    by_id = {r["id"]: r for r in a}
    differ = [(r, by_id[r["id"]]) for r in d if r["id"] in by_id and r != by_id[r["id"]]]
    assert not differ, differ[:3]
    if len(a) == len(d) and ids_a == ids_d:
        assert [r["id"] for r in a] == [r["id"] for r in d]  # same order
        assert db.content == api.content  # byte for byte


def test_crtsh_database_certificate_matches_the_web_api(live):
    api, db = _crtsh_twice(live, "https://crt.sh/?d=26838621667")
    if db.headers.get("x-crtsh-route") != "database":
        pytest.skip(f"crt.sh database unavailable: {live.app.service.crtsh.stats()['fallbacks']}")
    if api.status_code != 200:
        pytest.skip(f"crt.sh web API answered {api.status_code}")
    assert db.headers["content-type"] == api.headers["content-type"] == "application/pkix-cert"
    assert db.content == api.content


def test_crtsh_organisation_search_from_the_database(live):
    """?O= searches are the ones crt.sh's web front end most often fails (502) on."""
    r = get(live, "https://crt.sh/?O=Internet%20Corporation%20for%20Assigned%20Names%20and%20Numbers"
                  "&output=json&exclude=expired", tries=1)
    if r.headers.get("x-crtsh-route") != "database":
        pytest.skip(f"crt.sh database unavailable: {live.app.service.crtsh.stats()['fallbacks']}")
    rows = r.json()
    assert rows and all(set(x) == {"issuer_ca_id", "issuer_name", "common_name", "name_value", "id",
                                   "not_before", "not_after", "serial_number", "result_count"} for x in rows)
