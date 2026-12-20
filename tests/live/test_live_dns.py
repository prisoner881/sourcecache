"""Team Cymru's IP-to-network lookups through the DNS listener and through DNS over HTTPS."""

import time

import dns.exception
import dns.message
import dns.query
import dns.rcode
import dns.resolver
import pytest

from sourcecache import keys

pytestmark = pytest.mark.live

ZONE = "origin.asn.cymru.com"
IPS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "192.5.6.30"]


def qname(ip):
    return ".".join(reversed(ip.split("."))) + "." + ZONE


def ask(live, name, rdtype="TXT", tcp=False):
    q = dns.message.make_query(name, rdtype, use_edns=0, payload=1232)
    return (dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", port=live.dns_port, timeout=15)


def values(rrset):
    return sorted(r.to_text() for r in rrset)


def without_asns(texts):
    """A Team Cymru answer without its first field, the list of ASNs announcing the prefix."""
    return sorted(t.split("|", 1)[-1].strip() for t in texts)


def test_cymru_lookups_come_from_its_own_servers_over_many_ips(live):
    live.call(live.app.store.purge(source="dns"))
    before = live.stats()["sources"].get("dns", {})
    for ip in IPS:
        r = ask(live, qname(ip))
        if r.rcode() == dns.rcode.SERVFAIL:
            pytest.skip("Team Cymru's servers do not answer the ordinary resolver either")
        assert r.answer, r
        try:
            ordinary = dns.resolver.resolve(qname(ip), "TXT")
        except dns.exception.DNSException:
            continue  # the ordinary resolver sometimes gets no answer from these servers: nothing to compare
        # The ordinary resolver may hold an older copy (Team Cymru's records live 4 hours) while ours is
        # fresh from its servers: a network's list of ASNs can differ; the prefix, country and registry not.
        assert without_asns(values(r.answer[0])) == without_asns(values(ordinary))
    st = live.stats()
    if st["sources"]["dns"]["stored"] - before.get("stored", 0) < len(IPS):
        pytest.skip("Team Cymru's servers did not answer every question; the resolver did")
    live.call(live.app.store.set_last_use(live.app.pool.take_used()))
    used = live.sql("SELECT count(*) FROM last_use WHERE host = 'asn.cymru.com'")[0][0]
    assert used >= min(len(IPS), len(live.app.pool.ifaces))
    assert ask(live, qname(IPS[0]), tcp=True).answer
    after = live.stats()["sources"]["dns"]
    assert after["hits"] - st["sources"]["dns"]["hits"] == 1


def test_other_names_are_relayed(live):
    r = ask(live, "example.com", "A")
    assert r.answer and r.answer[0].rdtype == 1


def test_cymru_over_dns_over_https(live):
    start = time.time()
    q = dns.message.make_query(qname("8.8.4.4"), "TXT", use_edns=0, payload=1232)
    live.purge_key(keys.doh_post_key(keys.normalize("https", "dns.google", None, "/dns-query", ""), q.to_wire()))
    r = live.client.post("https://dns.google/dns-query", content=q.to_wire(),
                         headers={"content-type": "application/dns-message"})
    assert r.status_code == 200
    reply = dns.message.from_wire(r.content)
    if reply.rcode() == dns.rcode.SERVFAIL:
        pytest.skip("Team Cymru's servers do not answer the DoH service either")
    assert "15169" in reply.answer[0][0].to_text()
    if not live.sql("SELECT 1 FROM cache_entry WHERE source = 'dns' AND request LIKE '%4.4.8.8.origin%'"):
        # allowed only when Team Cymru's servers were silent (they are, for seconds at a time)
        live.call(live.app.pool.flush_refusals())
        failed = live.sql("SELECT 1 FROM rate_limit_event WHERE host = 'asn.cymru.com' AND at >= ?", start)
        paused = live.app.service.zones._paused  # or after failing earlier in this run
        assert failed or paused, "answered by the DoH service although Team Cymru's servers did not fail"
        pytest.skip("Team Cymru's servers did not answer; the DoH service did")


def test_ordinary_names_match_the_resolver_and_are_cached(live):
    live.call(live.app.store.purge(source="dns_lookup"))
    names = [("iana.org", "NS"), ("iana.org", "SOA"), ("example.com", "MX"), ("no-such-name-zz9x.iana.org", "A")]
    got = {q: ask(live, *q) for q in names}
    hits = live.stats()["sources"]["dns_lookup"]["hits"]
    for q in names:
        again = ask(live, *q, tcp=True)
        assert again.rcode() == got[q].rcode() and len(again.answer) == len(got[q].answer), q
    assert live.stats()["sources"]["dns_lookup"]["hits"] - hits >= 3  # one may have had a very short TTL
    assert values(got["iana.org", "NS"].answer[-1]) == values(dns.resolver.resolve("iana.org", "NS"))
    assert got["no-such-name-zz9x.iana.org", "A"].rcode() == dns.rcode.NXDOMAIN
