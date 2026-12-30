"""Live tests against the real sources. Run with ``pytest --live``.

They need network access and take a minute or two; upstream outages show up
as failures with the upstream's status in the message.
"""

import json
import re
import os
import shutil
import ssl
import subprocess
import time
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.live

DAY = 86400

# (url, source, expected status)
CACHED = [
    ("https://crt.sh/?q=example.com&output=json", "crtsh", 200),
    ("https://crt.sh/?d=26838621667", "crtsh", 200),  # a certificate download (domainfinder)
    ("https://rdap.org/domain/example.com", "rdap_domain", 302),
    ("https://rdap.arin.net/registry/ip/8.8.8.8", "rdap_ip", 200),
    ("https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=Apple%20Inc.", "gleif", 200),
    ("https://data.iana.org/rdap/dns.json", "iana", 200),
    ("https://dns.google/resolve?name=example.com&type=A", "doh", 200),
]
NEEDS_UA = [
    ("https://www.sec.gov/files/company_tickers.json", "sec", 200),
    ("https://data.sec.gov/submissions/CIK0000320193.json", "sec", 200),
    ("https://www.sec.gov/Archives/edgar/data/320193/index.json", "sec_archives", 200),
    ("https://efts.sec.gov/LATEST/search-index?q=%22Apple%20Inc.%22&forms=10-K,20-F", "sec", 200),
    ("https://query.wikidata.org/sparql?query=SELECT%20%3Fx%20WHERE%20%7B%20%3Fx%20%3Fy%20wd%3AQ312%20%7D"
     "%20LIMIT%201&format=json", "wikidata", 200),
]


def get(live, url, tries=3, **kw):
    """GET through the proxy; retry upstream 5xx (never cached) a few times."""
    for i in range(tries):
        r = live.client.get(url, **kw)
        if r.status_code < 500 or i == tries - 1:
            return r
        time.sleep(5)
    return r


def state(r):
    return r.headers.get("x-source-cache", "").split(";")[0]


def rate_limited(r) -> bool:
    """The upstream's own 429, or sourcecache's 429 while every interface rests for that host."""
    return r.status_code == 429


def skip_if_rate_limited(live, url, source, r):
    """Upstream quotas are not sourcecache failures: check nothing was cached, then skip."""
    if not rate_limited(r):
        return
    assert state(r) != "HIT"
    assert not live.sql("SELECT 1 FROM cache_entry WHERE source = ? AND status IN (429, 503)", source)
    pytest.skip(f"{source}: upstream rate limit ({r.status_code}); nothing cached")


def skip_if_upstream_error_page(live, url, source, status, r, **kw):
    """An upstream error page instead of the expected answer (crt.sh sometimes sends an HTML 404).
    sourcecache must not cache it: ask again and check it is not served from the cache."""
    ctype = r.headers.get("content-type", "")
    if r.status_code == status or "html" not in ctype.lower():
        return
    again = get(live, url, tries=1, **kw)
    assert state(again) != "HIT", f"{source}: an upstream HTML {r.status_code} page was cached"
    pytest.skip(f"{source}: upstream sent an HTML {r.status_code} page; not cached")


def miss_then_hit(live, url, source, status, fresh=False, **kw):
    """The answer is cached: the second request is a hit with the same body. The cache persists
    between runs, so the first may already be a hit; ``fresh`` clears the entry first and
    requires a miss (for tests about what comes back from upstream)."""
    if fresh:
        live.purge_url(url)
    r1 = get(live, url, **kw)
    skip_if_rate_limited(live, url, source, r1)
    skip_if_upstream_error_page(live, url, source, status, r1, **kw)
    assert r1.status_code == status, f"{url}: {r1.status_code} {r1.headers.get('x-source-cache')} {r1.text[:200]}"
    assert state(r1) in (("MISS",) if fresh else ("MISS", "HIT")), r1.headers.get("x-source-cache")
    assert f"source={source}" in r1.headers["x-source-cache"]
    if state(r1) == "HIT":
        assert r1.headers.get("age", "").isdigit()  # served from the persistent cache
    r2 = get(live, url, **kw)
    assert r2.status_code == status
    assert r2.headers["x-source-cache"] == f"HIT; source={source}"
    assert r2.content == r1.content
    return r1


@pytest.mark.parametrize("url,source,status", CACHED, ids=[c[1] + ("-cert" if "?d=" in c[0] else "") for c in CACHED])
def test_cached(live, url, source, status):
    miss_then_hit(live, url, source, status)


@pytest.mark.parametrize("url,source,status", NEEDS_UA, ids=[c[0].split("/")[2] + ":" + c[1] for c in NEEDS_UA])
def test_cached_with_generic_client_user_agent(live, needs_user_agent, url, source, status):
    """The client sends httpx's default User-Agent; sourcecache replaces it, so SEC/Wikidata answer."""
    assert live.client.headers["user-agent"].startswith("python-httpx/")
    miss_then_hit(live, url, source, status)


def test_rdap_redirect_target_is_cached(live):
    r = get(live, "https://rdap.org/domain/example.com")
    assert r.status_code == 302
    miss_then_hit(live, r.headers["location"], "rdap_domain", 200)


def test_target_websites_are_refused(live):
    for url in ("https://www.example.com/", "http://www.example.com/"):
        with pytest.raises(httpx.TransportError):
            live.client.get(url)


def test_lifetimes_respect_the_floor_and_the_source_ttl(live):
    # with a persistent cache everything may be a hit: fetch a few answers now
    fresh = ["https://data.iana.org/rdap/dns.json", "https://rdap.arin.net/registry/ip/8.8.8.8",
             "https://dns.google/resolve?name=example.com&type=A"]
    live.purge_url(*fresh)
    for url in fresh:
        get(live, url)
    for url, source, status in CACHED:
        get(live, url)
    # this run's answers are among the newest rows (the cache also holds older runs' and imports): there is no index on
    # fetched_at, and reading a table of gigabytes for it takes minutes on a busy disk
    rows = live.sql("SELECT source, request, expires_at - fetched_at FROM cache_entry"
                    " WHERE rowid > (SELECT MAX(rowid) FROM cache_entry) - 50000 AND fetched_at >= ?", live.started - 1)
    # the database is shared with the running service (other settings, e.g. DoH without the floor):
    # judge only the HTTP answers this test asked for
    asked = [u.split("://", 1)[1] for u in fresh + [c[0] for c in CACHED]]
    rows = [r for r in rows if r[0] in ("dns", "dns_lookup", "whois") or any(a in r[1] for a in asked)]
    assert rows
    by_source = {s.name: s for s in live.config.sources}
    for source, request, lifetime in rows:
        if source == "dns":  # follows its records' TTL, without the floor
            assert 1 <= lifetime <= max(z.ttl for z in live.config.dns_zones) + 1, (request, lifetime)
            continue
        if source == "dns_lookup":
            assert 1 <= lifetime <= live.config.dns_max_ttl + 1, (request, lifetime)
            continue
        if source == "whois":
            assert lifetime <= live.config.whois_ttl + 1, (request, lifetime)
            continue
        src = by_source[source]
        floor = src.min_ttl if src.min_ttl is not None else live.config.min_ttl
        assert lifetime <= src.ttl + 1, (request, lifetime)
        assert lifetime >= min(floor, src.negative_ttl) - 1, (request, lifetime)


def test_sec_short_max_age_is_floored(live, needs_user_agent):
    live.purge_url(NEEDS_UA[0][0])
    get(live, NEEDS_UA[0][0])
    (lifetime,), = live.sql("SELECT expires_at - fetched_at FROM cache_entry WHERE request LIKE ?",
                            "%company_tickers.json")
    assert lifetime >= DAY - 1  # SEC sends max-age of a few seconds


def test_stats(live):
    for url, source, status in CACHED:
        get(live, url)
        get(live, url)  # a hit even when this test runs alone
    st = live.stats()
    for _, source, _ in CACHED:
        s = st["sources"][source]
        assert s["hits"] >= 1 and s["errors"] == 0, (source, s)
    # a connection error that moved to another interface is not a failure; many would be
    assert all(i["errors"] <= max(2, i["requests"] // 20) for i in st["interfaces"]), st["interfaces"]
    names = {i["name"] for i in st["interfaces"]}
    expected = {i.name for i in live.config.interfaces} or {"default"}
    assert names == expected, (names, expected)
    # every interface carrying traffic: test_requests_to_one_host_spread_over_every_interface
    # (here everything may come from the persistent cache)


# -- a real tool through the proxy --------------------------------------------------

# The tool comparisons include a direct run, which leaves through the host's default route
# (ens33 here, kept for other tools' testing). Scheduled runs turn them off.
# They are also written for tools that send everything through the proxy variables. sourcecache now
# refuses target websites, so they wait until the tools can send their source requests alone.
TOOLS_OFF = pytest.mark.skip(reason="the tools cannot send only their source requests through sourcecache yet")

DNSCHECKER = Path(os.environ.get("SOURCECACHE_TEST_DNSCHECKER", Path.home() / "dnschecker/.venv/bin/dnschecker"))
STABLE_CHECKS = ("domain", "delegation", "consistency", "caa", "mail", "takeover")


def run_dnschecker(tmp_path, name, env_extra):
    out = tmp_path / f"{name}.json"
    env = {k: v for k, v in os.environ.items() if not k.upper().endswith("_PROXY")} | env_extra
    subprocess.run([str(DNSCHECKER), "--format", "json", "-o", str(out), "--no-propagation", "example.com"],
                   env=env, check=True, capture_output=True, timeout=600)
    d = json.loads(out.read_text())["domains"][0]
    return {c: d["checks"][c]["status"] for c in STABLE_CHECKS if c in d["checks"]}


@pytest.mark.skipif(not DNSCHECKER.exists() or not shutil.which("env"), reason="dnschecker not installed")
@TOOLS_OFF
def test_dnschecker_matches_direct_and_hits_the_cache(live, tmp_path):
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(Path(ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt").read_bytes()
                       + (live.tmp / "ca.pem").read_bytes())
    proxied = {"HTTPS_PROXY": live.proxy, "HTTP_PROXY": live.proxy,
               "SSL_CERT_FILE": str(bundle), "REQUESTS_CA_BUNDLE": str(bundle)}
    first = run_dnschecker(tmp_path, "proxy1", proxied)
    hits_before = sum(s["hits"] for s in live.stats()["sources"].values())
    second = run_dnschecker(tmp_path, "proxy2", proxied)
    hits_after = sum(s["hits"] for s in live.stats()["sources"].values())
    direct = run_dnschecker(tmp_path, "direct", {})
    assert hits_after > hits_before, "second dnschecker run produced no cache hits"
    assert first == direct and second == direct, (first, second, direct)


# -- domainfinder (slow, opt-in: SOURCECACHE_TEST_DOMAINFINDER=1) -------------------

DOMAINFINDER = Path(os.environ.get("SOURCECACHE_TEST_DOMAINFINDER_BIN",
                                   Path.home() / "domainfinder/.venv/bin/domainfinder"))
DF_SEED = os.environ.get("SOURCECACHE_TEST_DOMAINFINDER_SEED", "jamf.com")


def run_domainfinder(tmp_path, name, env_extra):
    out = tmp_path / f"df-{name}.json"
    env = {k: v for k, v in os.environ.items() if not k.upper().endswith("_PROXY")} | env_extra
    t0 = time.monotonic()
    # domainfinder as it normally runs: crt.sh's database first (port 5432, its own connection), web API as fallback
    p = subprocess.run([str(DOMAINFINDER), DF_SEED, "--no-cache", "--max-candidates", "60",
                        "-o", str(out)],
                       env=env, cwd=DOMAINFINDER.parents[2], capture_output=True, text=True, timeout=1800)
    assert p.returncode == 0, p.stderr[-2000:]
    doc = json.loads(out.read_text())
    # every verified candidate with its verdict and score (rejected ones too: a seed may own nothing new)
    verdicts = {(r.get("domain_ascii") or r["domain"]): (section, r.get("score"))
                for section in ("owned", "needs_review", "rejected") for r in doc.get(section) or []}
    return verdicts, time.monotonic() - t0


@pytest.mark.skipif(os.environ.get("SOURCECACHE_TEST_DOMAINFINDER") != "1" or not DOMAINFINDER.exists(),
                    reason="set SOURCECACHE_TEST_DOMAINFINDER=1 (slow; uses HackerTarget's free quota)")
@TOOLS_OFF
def test_domainfinder_matches_direct_and_hits_the_cache(live, tmp_path):
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(Path(ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt").read_bytes()
                       + (live.tmp / "ca.pem").read_bytes())
    proxied = {"HTTPS_PROXY": live.proxy, "HTTP_PROXY": live.proxy,
               "SSL_CERT_FILE": str(bundle), "REQUESTS_CA_BUNDLE": str(bundle)}
    first, t1 = run_domainfinder(tmp_path, "proxy1", proxied)
    hits_before = sum(s["hits"] for s in live.stats()["sources"].values())
    second, t2 = run_domainfinder(tmp_path, "proxy2", proxied)
    hits_after = sum(s["hits"] for s in live.stats()["sources"].values())
    direct, t3 = run_domainfinder(tmp_path, "direct", {})
    owned = lambda v: sum(1 for s, _ in v.values() if s == "owned")
    print(f"\ndomainfinder {DF_SEED}: proxy1 {t1:.0f}s, proxy2 {t2:.0f}s, direct {t3:.0f}s; "
          f"{len(direct)} verified, {owned(direct)} owned; cache hits +{hits_after - hits_before}")
    print("per source:", {k: (v["hits"], v["misses"], v["not_stored"]) for k, v in live.stats()["sources"].items()})
    assert first, "domainfinder verified no candidates through the proxy"
    assert hits_after > hits_before, "second domainfinder run produced no cache hits"
    for name, run in (("proxy1", first), ("proxy2", second)):
        assert set(run) == set(direct), f"{name}: different candidates verified"
        # verdicts must match; a score may move when a registry rate-limits one run and not another
        differ = {d: (run[d], direct[d]) for d in run if run[d][0] != direct[d][0]}
        assert not differ, f"{name} verdicts differ from the direct run: {differ}"
        scores = {d: (run[d][1], direct[d][1]) for d in run if run[d][1] != direct[d][1]}
        if scores:
            print(f"{name}: scores differ (verdicts the same): {scores}")


# -- mailchecker ------------------------------------------------------------------------

MAILCHECKER = Path(os.environ.get("SOURCECACHE_TEST_MAILCHECKER", Path.home() / "mailchecker/.venv/bin/mailchecker"))
MC_DOMAIN = os.environ.get("SOURCECACHE_TEST_MAILCHECKER_DOMAIN", "jamf.com")
# blocklists: DNS queries to the lists themselves, answered live; smtp: off (--no-smtp)
MC_VOLATILE = {"blocklists", "smtp", "posture"}
MC_LOOKUP_FAILED = re.compile(r"(_failed|_error|_unavailable|_timeout|_rate_limited)$")


def run_mailchecker(tmp_path, name, env_extra):
    out = tmp_path / f"mc-{name}.json"
    env = {k: v for k, v in os.environ.items() if not k.upper().endswith("_PROXY")} | env_extra
    t0 = time.monotonic()
    p = subprocess.run([str(MAILCHECKER), "--format", "json", "-o", str(out), "--no-smtp", "--dns", "doh",
                        "--dkim-ct", MC_DOMAIN], env=env, capture_output=True, text=True, timeout=900)
    assert p.returncode == 0, p.stderr[-2000:]
    d = json.loads(out.read_text())["domains"][0]
    verdicts, lookup_failures = {}, []
    for c, v in d["checks"].items():
        if c in MC_VOLATILE:
            continue
        found = []
        for f in v["findings"]:
            # an upstream lookup that failed in this run only (crt.sh down, rate limit): reported, not compared
            if MC_LOOKUP_FAILED.search(f["id"]):
                lookup_failures.append(f["id"])
            else:
                found.append((f["id"], f["status"]))
        verdicts[c] = sorted(found)
    return verdicts, lookup_failures, time.monotonic() - t0


@pytest.mark.skipif(not MAILCHECKER.exists(), reason="mailchecker not installed")
@TOOLS_OFF
def test_mailchecker_matches_direct_and_hits_the_cache(live, tmp_path):
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(Path(ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt").read_bytes()
                       + (live.tmp / "ca.pem").read_bytes())
    proxied = {"HTTPS_PROXY": live.proxy, "HTTP_PROXY": live.proxy,
               "SSL_CERT_FILE": str(bundle), "REQUESTS_CA_BUNDLE": str(bundle)}
    first, f1, t1 = run_mailchecker(tmp_path, "proxy1", proxied)
    hits_before = sum(s["hits"] for s in live.stats()["sources"].values())
    second, f2, t2 = run_mailchecker(tmp_path, "proxy2", proxied)
    hits_after = sum(s["hits"] for s in live.stats()["sources"].values())
    direct, f3, t3 = run_mailchecker(tmp_path, "direct", {})
    print(f"\nmailchecker {MC_DOMAIN}: proxy1 {t1:.0f}s, proxy2 {t2:.0f}s, direct {t3:.0f}s; "
          f"cache hits +{hits_after - hits_before}; lookup failures proxy1 {f1}, proxy2 {f2}, direct {f3}")
    assert hits_after > hits_before, "second mailchecker run produced no cache hits"
    for name, run in (("proxy1", first), ("proxy2", second)):
        differ = {c: (run.get(c), direct.get(c)) for c in set(run) | set(direct) if run.get(c) != direct.get(c)}
        assert not differ, f"{name} differs from the direct run: {differ}"
