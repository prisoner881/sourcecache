"""DNS zones asked at their own servers, the DNS listener, and the DNS-over-HTTPS way in."""

import asyncio
import base64
import contextlib
import struct

import pytest

import dns.asyncquery
import dns.exception
import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from sourcecache import config

from .conftest import free_port
from .test_e2e import FAST, LOOPS, run, running

NAME = "8.8.8.8.origin.asn.cymru.com"


class FakeDns:
    """A name server on 127.0.0.1 (UDP and TCP) that records who asked what."""

    def __init__(self, answer):
        self.answer, self.port, self.asked = answer, free_port(), []

    def reply(self, wire, client, tcp):
        q = dns.message.from_wire(wire)
        self.asked.append((client, q.question[0].name.to_text(True).lower(), tcp, bool(q.flags & dns.flags.RD)))
        r = self.answer(q, client, tcp)
        return None if r is None else r.to_wire(max_size=65535)

    @contextlib.asynccontextmanager
    async def serving(self):
        fake = self

        class P(asyncio.DatagramProtocol):
            def connection_made(self, t):
                self.t = t

            def datagram_received(self, data, addr):
                out = fake.reply(data, addr[0], False)
                if out is not None:
                    self.t.sendto(out, addr)

        async def client(r, w):
            with contextlib.suppress(asyncio.IncompleteReadError):
                size = struct.unpack("!H", await r.readexactly(2))[0]
                out = fake.reply(await r.readexactly(size), w.get_extra_info("peername")[0], True)
                w.write(struct.pack("!H", len(out)) + out)
                await w.drain()
            w.close()
        t, _ = await asyncio.get_running_loop().create_datagram_endpoint(P, local_addr=("127.0.0.1", self.port))
        s = await asyncio.start_server(client, "127.0.0.1", self.port)
        try:
            yield self
        finally:
            t.close()
            s.close()


def txt(q, text="15169 | 8.8.8.0/24 | US | arin | 2023-12-28", ttl=300, flags=dns.flags.AA):
    r = dns.message.make_response(q)
    r.flags |= flags
    r.answer.append(dns.rrset.from_text(q.question[0].name, ttl, "IN", "TXT", f'"{text}"'))
    return r


def rcode(q, code, aa=True):
    r = dns.message.make_response(q)
    if aa:
        r.flags |= dns.flags.AA
    r.set_rcode(code)
    return r


@contextlib.asynccontextmanager
async def setup(tmp_path, upstream, zone_answer, resolver_answer=lambda q, c, t: txt(q, "from the resolver", flags=0)):
    zone, resolver = FakeDns(zone_answer), FakeDns(resolver_answer)
    port = free_port()
    extra = {"dns": {"listeners": [f"127.0.0.1:{port}"], "forward": f"127.0.0.1:{resolver.port}", "timeout": "300ms",
                     "zones": [{"name": "cymru", "zones": ["asn.cymru.com"], "servers": [f"127.0.0.1:{zone.port}"]}]}}
    async with zone.serving(), resolver.serving(), running(tmp_path, upstream, extra=extra) as (app, c, *_):
        async def ask(name=NAME, rdtype="TXT", tcp=False, **kw):
            q = dns.message.make_query(name, rdtype, **kw)
            how = dns.asyncquery.tcp if tcp else dns.asyncquery.udp
            return await how(q, "127.0.0.1", port=port, timeout=5)
        yield app, c, ask, zone, resolver


def text(reply):
    return reply.answer[0][0].to_text().strip('"')


def test_a_zone_is_asked_at_its_own_server_from_each_interface_and_cached(tmp_path, upstream):
    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q)) as (app, _, ask, zone, resolver):
            for n in range(6):
                assert text(await ask(f"{n}.8.8.8.origin.asn.cymru.com")).startswith("15169")
            assert sorted(c for c, *_ in zone.asked) == sorted(LOOPS * 2)  # every interface in turn
            assert not any(rd for *_, rd in zone.asked)  # not a recursive question
            again = await ask("3.8.8.8.ORIGIN.asn.cymru.com")  # case does not matter
            assert text(again).startswith("15169") and len(zone.asked) == 6 and resolver.asked == []
            assert again.flags & dns.flags.RA and not again.flags & dns.flags.AA
            st = await app.service.stats()
            assert st["sources"]["dns"]["hits"] == 1 and st["sources"]["dns"]["stored"] == 6

    run(t())


def test_the_ttl_counts_down_and_is_kept(tmp_path, upstream):
    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q, ttl=2)) as (app, _, ask, zone, _r):
            assert (await ask()).answer[0].ttl == 2
            await asyncio.sleep(1.1)
            assert (await ask()).answer[0].ttl == 1 and len(zone.asked) == 1
            await asyncio.sleep(1.1)
            assert (await ask()).answer[0].ttl == 2 and len(zone.asked) == 2  # not the 1-day floor

    run(t())


def test_other_names_go_to_the_resolver_once_and_are_cached(tmp_path, upstream):
    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q)) as (app, _, ask, zone, resolver):
            for tcp in (False, True):
                assert text(await ask("example.com", tcp=tcp)) == "from the resolver"
                assert text(await ask("NOTASN.cymru.com", tcp=tcp)) == "from the resolver"  # a like-named neighbour
            assert zone.asked == [] and [(n, rd) for _, n, _, rd in resolver.asked] == [
                ("example.com", True), ("notasn.cymru.com", True)]
            st = (await app.service.stats())["sources"]
            assert "dns" not in st and st["dns_lookup"]["hits"] == 2

    run(t())


def test_ordinary_answers_live_as_long_as_their_records(tmp_path, upstream):
    """Not the 1-day floor; "no such name" for the SOA's time; failures not at all."""
    def resolver_answer(q, c, tcp):
        name = q.question[0].name.to_text(True)
        if name == "gone.test":
            r = rcode(q, dns.rcode.NXDOMAIN, aa=False)
            r.authority.append(dns.rrset.from_text("test.", 60, "IN", "SOA", "ns. host. 1 2 3 4 60"))
            return r
        if name == "broken.test":
            return rcode(q, dns.rcode.SERVFAIL, aa=False)
        return txt(q, ttl=1, flags=0)

    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q), resolver_answer) as (app, _, ask, _z, resolver):
            count = lambda n: sum(x[1] == n for x in resolver.asked)
            await ask("short.test"), await ask("short.test")
            assert count("short.test") == 1
            await asyncio.sleep(1.1)
            await ask("short.test")
            assert count("short.test") == 2
            for _ in range(2):
                assert (await ask("gone.test")).rcode() == dns.rcode.NXDOMAIN
                assert (await ask("broken.test")).rcode() == dns.rcode.SERVFAIL
            assert count("gone.test") == 1 and count("broken.test") == 2

    run(t())


def test_questions_that_differ_are_not_mixed_up(tmp_path, upstream):
    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q)) as (app, _, ask, _z, resolver):
            ecs = dns.edns.ECSOption("192.0.2.0", 24)
            await ask("a.test"), await ask("a.test", want_dnssec=True)
            assert len(resolver.asked) == 2  # DNSSEC records wanted: another answer
            await ask("a.test", use_edns=0, options=[ecs]), await ask("a.test", use_edns=0, options=[ecs])
            await ask("a.test", flags=0)  # no recursion wanted
            assert len(resolver.asked) == 5  # relayed each time, never cached

    run(t())


def test_no_such_name_is_cached_for_the_zones_negative_ttl(tmp_path, upstream):
    def answer(q, c, tcp):
        r = rcode(q, dns.rcode.NXDOMAIN)
        r.authority.append(dns.rrset.from_text("asn.cymru.com.", 60, "IN", "SOA", "ns. host. 1 2 3 4 60"))
        return r

    async def t():
        async with setup(tmp_path, upstream, answer) as (app, _, ask, zone, resolver):
            for _ in range(2):
                r = await ask()
                assert r.rcode() == dns.rcode.NXDOMAIN and r.authority
            assert len(zone.asked) == 1 and resolver.asked == []

    run(t())


def test_a_long_answer_comes_over_tcp_and_is_cut_for_a_udp_client(tmp_path, upstream):
    long = "x" * 200

    def answer(q, c, tcp):
        if not tcp:
            return _cut(q)
        r = txt(q)
        r.answer[0] = dns.rrset.from_text(q.question[0].name, 300, "IN", "TXT", *[f'"{n}{long}"' for n in range(5)])
        return r

    def _cut(q):
        r = rcode(q, dns.rcode.NOERROR)
        r.flags |= dns.flags.TC
        return r

    async def t():
        async with setup(tmp_path, upstream, answer) as (app, _, ask, zone, resolver):
            r = await ask()  # no EDNS: 512 bytes at most
            assert r.flags & dns.flags.TC and not r.answer
            assert len((await ask(tcp=True)).answer[0]) == 5
            assert len((await ask(use_edns=0, payload=4096)).answer[0]) == 5
            assert [tcp for *_, tcp, _ in zone.asked] == [False, True] and resolver.asked == []

    run(t())


def test_a_refusal_moves_to_another_interface(tmp_path, upstream):
    async def t():
        def answer(q, client, tcp):
            return rcode(q, dns.rcode.REFUSED) if client == LOOPS[0] else txt(q)
        async with setup(tmp_path, upstream, answer) as (app, _, ask, zone, resolver):
            assert text(await ask()).startswith("15169") and resolver.asked == []
            await app.pool.flush_refusals()
            (event,) = await app.store.refusals(0)
            assert (event["host"], event["kind"], event["interface"]) == ("asn.cymru.com", "blocked", "lo0")

    run(t())


def test_when_the_zones_servers_fail_the_resolver_answers(tmp_path, upstream):
    for answer in (lambda q, c, t: None, lambda q, c, t: rcode(q, dns.rcode.SERVFAIL),
                   lambda q, c, t: txt(q, flags=0)):  # silent; failing; not the zone's server
        async def t():
            async with setup(tmp_path, upstream, answer) as (app, _, ask, zone, resolver):
                assert text(await ask()) == "from the resolver"
                assert len(zone.asked) == 3 and len(resolver.asked) == 1
                assert (await app.store.stats()).get("dns") is None  # nothing stored
                app.pool._state.clear()

        run(t())
        (tmp_path / "cache.sqlite").unlink()


def test_dns_over_https_questions_below_a_zone_take_the_same_way(tmp_path, upstream):
    async def t():
        zone = FakeDns(lambda q, c, tcp: txt(q))
        extra = {"sources": [{"name": "doh", "limits": FAST, "min_ttl": "0s"}],
                 "upstream_override": {"dns.google": f"http://127.0.0.1:{upstream.port}"},
                 "dns": {"zones": [{"name": "cymru", "zones": ["asn.cymru.com"],
                                    "servers": [f"127.0.0.1:{zone.port}"]}]}}
        async with zone.serving(), running(tmp_path, upstream, extra=extra) as (app, c, *_):
            async def post(q):
                r = await c.post("https://dns.google/dns-query", content=q.to_wire(),
                                 headers={"content-type": "application/dns-message"})
                assert r.status_code == 200
                return dns.message.from_wire(r.content), r.headers["x-source-cache"]
            for n in range(2):
                q = dns.message.make_query(NAME, "TXT", use_edns=0, payload=1232)
                a, state = await post(q)
                assert q.is_response(a) and text(a).startswith("15169")
                assert state.startswith("MISS" if n == 0 else "HIT")
            q = dns.message.make_query("AS15169.asn.cymru.com", "TXT")
            packed = base64.urlsafe_b64encode(q.to_wire()).decode().rstrip("=")
            r = await c.get(f"https://dns.google/dns-query?dns={packed}")
            assert text(dns.message.from_wire(r.content)).startswith("15169")
            assert len(zone.asked) == 2 and upstream.count("/dns-query") == 0
            other, _ = await post(dns.message.make_query("example.com", "A"))
            assert other.answer and upstream.count("/dns-query") == 1  # all else: the DoH service

    run(t())


def test_dns_configuration():
    c = config.parse({"dns": {"listeners": ["127.0.0.1:5353"], "forward": "192.0.2.53"}})
    assert c.dns_listeners == [("127.0.0.1", 5353)] and c.dns_forward == ("192.0.2.53", 53)
    assert [z.name for z in c.dns_zones] == ["cymru"]  # kept from the defaults
    assert config.parse({}).dns_listeners == []


def test_silent_servers_are_left_alone_for_a_while(tmp_path, upstream, monkeypatch):
    from sourcecache import dnszones
    monkeypatch.setattr(dnszones, "PAUSE", 1.0, raising=False)
    up = [False]

    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q) if up[0] else None) as (app, _, ask, zone, res):
            for n in range(4):
                app.pool._state.clear()  # (the test has only three interfaces: let them all be tried again)
                assert text(await ask(f"{n}.8.8.8.origin.asn.cymru.com")) == "from the resolver"
            assert len(zone.asked) == 6 and len(res.asked) == 4  # two questions, three tries each; then none
            up[0] = True
            app.pool._state.clear()
            await asyncio.sleep(1.1)
            assert text(await ask()).startswith("15169")  # asked again after the pause
            assert text(await ask("5.8.8.8.origin.asn.cymru.com")).startswith("15169")

    run(t())


def test_a_lost_question_is_sent_again(tmp_path, upstream, monkeypatch):
    monkeypatch.setattr("sourcecache.dnszones.RESEND", 0.2)
    seen = []

    def drops_the_first(q, c, tcp):
        seen.append(1)
        return None if len(seen) == 1 else txt(q, "second time", flags=0)

    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q), drops_the_first) as (app, _, ask, *_r):
            assert text(await ask("example.com")) == "second time" and len(seen) == 2

    run(t())


def test_a_reply_that_cannot_be_read_is_passed_on_as_it_is(tmp_path, upstream, caplog):
    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q)) as (app, _, ask, zone, resolver):
            whole = resolver.reply
            resolver.reply = lambda wire, client, tcp: whole(wire, client, tcp)[:-3]  # the last record cut short
            with pytest.raises(dns.exception.DNSException):  # the resolver's own bytes, not a server failure
                await ask("example.com")
            st = (await app.service.stats())["sources"]["dns_lookup"]
            assert st["not_stored"] == {"unreadable reply": 1} and st["errors"] == 0
            assert not [r for r in caplog.records if r.levelname == "ERROR"]

    run(t())


def test_when_the_resolver_fails_an_expired_answer_stands_in(tmp_path, upstream):
    """RFC 8767 serve-stale: for dns.stale_for after expiry, with a 30 s TTL."""
    failing = {"on": False}

    def resolver(q, c, tcp):
        return rcode(q, dns.rcode.SERVFAIL, aa=False) if failing["on"] else txt(q, "from the resolver", ttl=1, flags=0)

    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q), resolver) as (app, _, ask, zone, res):
            assert text(await ask("example.com")) == "from the resolver"
            await asyncio.sleep(1.2)
            failing["on"] = True
            r = await ask("example.com")
            assert r.rcode() == dns.rcode.NOERROR and text(r) == "from the resolver" and r.answer[0].ttl == 30
            assert (await ask("other.example")).rcode() == dns.rcode.SERVFAIL  # nothing to stand in
            assert (await app.service.stats())["sources"]["dns_lookup"]["stale"] == 1

    run(t())


def test_a_question_for_one_server_is_asked_there_and_cached_per_server(tmp_path, upstream):
    """domainfinder asks a domain's own nameservers (authoritative?) and its registry's (the delegation)."""
    import socket as _socket
    import struct as _struct

    from sourcecache.dnszones import DIRECT_OPTION

    def own(q, c, tcp):  # an authoritative NS answer, or a referral when asked without recursion
        r = dns.message.make_response(q)
        if q.flags & dns.flags.RD:
            r.flags |= dns.flags.AA
            r.answer.append(dns.rrset.from_text(q.question[0].name, 600, "IN", "NS", "ns1.example.net."))
        else:
            r.authority.append(dns.rrset.from_text(q.question[0].name, 900, "IN", "NS", "ns9.example.net."))
        return r

    async def t():
        server = FakeDns(own)
        async with server.serving(), setup(tmp_path, upstream, lambda q, c, tcp: txt(q)) as (app, _, ask, zone, res):
            opt = dns.edns.GenericOption(DIRECT_OPTION, _struct.pack("!H", server.port) + _socket.inet_aton("127.0.0.1"))
            r1 = await ask("acme.example", "NS", use_edns=0, options=[opt])
            assert r1.flags & dns.flags.AA and r1.answer[0][0].to_text() == "ns1.example.net."
            assert any(o.otype == DIRECT_OPTION for o in r1.options)  # the cache asked: echoed
            r2 = await ask("acme.example", "NS", use_edns=0, options=[opt])
            assert r2.answer[0][0].to_text() == "ns1.example.net." and len(server.asked) == 1  # cached
            r3 = await ask("acme.example", "NS", use_edns=0, options=[opt], flags=0)  # no recursion: the referral
            assert not r3.answer and r3.authority[0][0].to_text() == "ns9.example.net." and len(server.asked) == 2
            assert res.asked == []  # never the ordinary resolver
            st = (await app.service.stats())["sources"]["dns_direct"]
            assert st["requests"] == 3 and st["hits"] == 1 and st["stored"] == 2

    run(t())


def test_a_nameserver_that_refuses_is_asked_once_and_its_refusal_passed_on(tmp_path, upstream):
    """A lame nameserver refuses questions about zones it does not serve: the same from every address."""
    import socket as _socket
    import struct as _struct

    from sourcecache.dnszones import DIRECT_OPTION

    async def t():
        server = FakeDns(lambda q, c, tcp: rcode(q, dns.rcode.REFUSED, aa=False))
        async with server.serving(), setup(tmp_path, upstream, lambda q, c, tcp: txt(q)) as (app, _, ask, zone, res):
            opt = dns.edns.GenericOption(DIRECT_OPTION, _struct.pack("!H", server.port) + _socket.inet_aton("127.0.0.1"))
            r = await ask("lame.example", "NS", use_edns=0, options=[opt])
            assert r.rcode() == dns.rcode.REFUSED and any(o.otype == DIRECT_OPTION for o in r.options)
            assert len(server.asked) == 1  # not from the other interfaces
            await app.pool.flush_refusals()
            assert not [e for e in await app.store.refusals(0) if e["host"] == "127.0.0.1"]
            assert (await app.service.stats())["sources"]["dns_direct"]["not_stored"] == {"REFUSED": 1}

    run(t())


def test_a_dns_question_can_ask_for_fresh_data(tmp_path, upstream):
    import time
    from sourcecache import fresh

    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q)) as (app, _, ask, zone, resolver):
            for _ in range(2):
                await ask("fresh.example.com")
            assert len(resolver.asked) == 1
            await asyncio.sleep(0.05)
            opt = [fresh.dns_option(time.time())]
            assert text(await ask("fresh.example.com", use_edns=0, options=opt)) == "from the resolver"
            assert len(resolver.asked) == 2
            await ask("fresh.example.com")
            assert len(resolver.asked) == 2

    run(t())


def test_a_blocklists_refusal_is_relayed_but_not_kept(tmp_path, upstream):
    """URIBL answers 127.0.0.1 and Spamhaus/Sender Score 127.255.255.x to a resolver they refuse: that
    belongs to the moment, so the next question asks again; real listings (127.0.0.2) are kept."""
    def answer(q, c, tcp):
        r = dns.message.make_response(q)
        name = q.question[0].name.to_text()
        ip = "127.0.0.1" if "uribl" in name else "127.255.255.255" if "senderscore" in name else "127.0.0.2"
        r.answer.append(dns.rrset.from_text(q.question[0].name, 600, "IN", "A", ip))
        return r

    async def t():
        async with setup(tmp_path, upstream, lambda q, c, tcp: txt(q), answer) as (app, _, ask, zone, resolver):
            for _ in range(2):
                await ask("test.uribl.com.multi.uribl.com", "A")
                await ask("2.0.0.127.score.senderscore.com", "A")
                await ask("2.0.0.127.zen.example-bl.org", "A")
            names = [n for _, n, _, _ in resolver.asked]
            assert names.count("test.uribl.com.multi.uribl.com") == 2
            assert names.count("2.0.0.127.score.senderscore.com") == 2
            assert names.count("2.0.0.127.zen.example-bl.org") == 1

    run(t())
