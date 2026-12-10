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
    ("https://grep.app/api/search?q=example.com&page=1", "grepapp"),
    ("https://dnshistory.org/subdomains/1/example.com", "dnshistory"),
    ("http://www.sitedossier.com/parentdomain/example.com/1", "sitedossier"),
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
    miss_then_hit(live, url, "entra", 400)
    negative, lifetime = lifetime_of(live, "entra", "%no-such-tenant%")
    assert negative == 1 and lifetime <= 3600 + 1


def test_unregistered_domain_rdap_404_is_a_negative_answer(live):
    url = "https://rdap.verisign.com/com/v1/domain/no-such-domain-zz9x.com"
    miss_then_hit(live, url, "rdap_domain", 404)
    negative, lifetime = lifetime_of(live, "rdap_domain", "%no-such-domain-zz9x%")
    assert negative == 1 and lifetime <= 3600 + 1


def test_cloudflare_doh_json(live):
    miss_then_hit(live, "https://cloudflare-dns.com/dns-query?name=example.org&type=A", "doh", 200,
                  headers={"Accept": "application/dns-json"})


def test_doh_post_is_cached_and_carries_each_callers_id(live):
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


def test_whois_listener_caches(live):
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
    before = {i["name"]: i["requests"] for i in live.stats()["interfaces"]}
    tag = time.time_ns()
    for n in range(3 * len(ifaces)):
        r = live.client.get(f"https://dns.google/resolve?name=lb{n}-{tag}.example.com&type=A")
        assert r.status_code == 200, r.text[:200]
    after = {i["name"]: i["requests"] for i in live.stats()["interfaces"]}
    used = {name: after[name] - before.get(name, 0) for name in ifaces}
    assert all(n >= 2 for n in used.values()), used
