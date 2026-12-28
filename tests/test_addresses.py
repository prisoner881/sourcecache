"""Interfaces whose address is looked up by name (DHCP): it can change or vanish while sourcecache runs."""

import asyncio
import errno
import resource

import pytest

from sourcecache import outbound

from .test_e2e import FAST, run, running


@pytest.fixture
def addresses(monkeypatch):
    """The interfaces' current addresses, as the system would report them."""
    now = {"va": "127.0.0.1", "vb": "127.0.0.2"}
    monkeypatch.setattr(outbound, "interface_ipv4", now.get)
    monkeypatch.setattr(outbound, "interface_exists", lambda name: name in ("va", "vb"), raising=False)
    return now


def _cfg(upstream, *names):
    return {"sources": [{"name": "crtsh", "limits": FAST, "crtsh_database": False}],
            "upstream_override": {"crt.sh": f"http://127.0.0.1:{upstream.port}"},
            "outbound": {"interfaces": [{"name": n} for n in names], "public_ip_check": {"url": None}}}


async def _get(c, q):
    return await c.get(f"https://crt.sh/?q={q}&output=json")


def test_a_changed_address_is_used_at_once(tmp_path, upstream, addresses):
    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va")) as (app, c, *_):
            assert (await _get(c, "before")).status_code == 200
            addresses["va"] = "127.0.0.3"  # the lease was renewed with another address
            assert (await _get(c, "after")).status_code == 200
            assert set(upstream.addresses("q=before")) == {"127.0.0.1"}
            assert set(upstream.addresses("q=after")) == {"127.0.0.3"}
            assert (await app.service.stats())["interfaces"][0]["address"] == "127.0.0.3"

    run(t())


def test_an_interface_without_an_address_is_skipped_until_it_has_one(tmp_path, upstream, addresses):
    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va", "vb")) as (app, c, *_):
            addresses["va"] = None
            for n in range(4):
                assert (await _get(c, f"down{n}")).status_code == 200
            assert set(upstream.addresses("q=down")) == {"127.0.0.2"}
            addresses["va"] = "127.0.0.1"
            for n in range(4):
                assert (await _get(c, f"up{n}")).status_code == 200
            assert "127.0.0.1" in upstream.addresses("q=up")
            await app.pool.flush_refusals()
            assert await app.store.refusals(0) == []  # nothing the source did

    run(t())


def test_a_moment_without_any_address_is_waited_out(tmp_path, upstream, addresses):
    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va")) as (app, c, *_):
            addresses["va"] = None
            asyncio.get_running_loop().call_later(0.8, addresses.update, {"va": "127.0.0.2"})
            assert (await _get(c, "gap")).status_code == 200
            assert set(upstream.addresses("q=gap")) == {"127.0.0.2"}

    run(t())


def test_no_address_for_long_is_an_error_not_another_route(tmp_path, upstream, addresses, monkeypatch):
    monkeypatch.setattr(outbound, "ADDRESS_WAIT", 0.3, raising=False)

    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va")) as (app, c, *_):
            addresses["va"] = None
            r = await _get(c, "gone")
            assert r.status_code == 502 and b"address" in r.content
            assert upstream.count("q=gone") == 0  # never sent through the default route

    run(t())


def test_starts_while_an_interface_has_no_address(tmp_path, upstream, addresses):
    addresses["vb"] = None

    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va", "vb")) as (app, c, *_):
            assert (await _get(c, "start")).status_code == 200
            app.pool.config.public_ip_check_url = f"http://127.0.0.1:{upstream.port}/"
            assert any("no IPv4 address" in p for p in await app.pool.check_public_ips())

    run(t())


def test_public_addresses_are_learned_once_the_interfaces_have_one(tmp_path, upstream, addresses, monkeypatch):
    """Started before DHCP was done: the start-up check saw nothing, a later one fills it in."""
    monkeypatch.setattr(outbound, "ADDRESS_WAIT", 0)
    was, addresses["va"], addresses["vb"] = dict(addresses), None, None

    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va", "vb")) as (app, *_):
            pool = app.pool
            pool.config.public_ip_check_url = f"http://127.0.0.1:{upstream.port}/"
            await pool.learn_public_ips()  # checks switched off: asks nothing
            assert all(i.observed_public_ip is None for i in pool.ifaces)
            pool.check_ips = True
            await pool.learn_public_ips()  # still no address
            assert all(i.observed_public_ip is None for i in pool.ifaces)
            addresses.update(was)
            await pool.learn_public_ips()
            assert all(i.observed_public_ip for i in pool.ifaces)

    run(t())


def test_startup_waits_for_the_first_addresses(tmp_path, upstream, addresses, monkeypatch):
    monkeypatch.setattr(outbound, "ADDRESS_WAIT", 5)
    was, addresses["va"], addresses["vb"] = dict(addresses), None, None

    async def t():
        asyncio.get_running_loop().call_later(0.5, addresses.update, was)
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va", "vb")) as (app, c, *_):
            assert all(i.up and i.client for i in app.pool.ifaces)
            assert (await _get(c, "late")).status_code == 200

    run(t())


def test_an_interface_that_does_not_exist_still_stops_startup(tmp_path, upstream, addresses):
    async def t():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va", "typo")):
            pass

    with pytest.raises(ValueError, match="typo"):
        run(t())


def test_stopping_does_not_wait_for_idle_clients(tmp_path, upstream, monkeypatch):
    """A tool that keeps its connection open must not hold up the shutdown."""
    import time

    from sourcecache import httpio
    monkeypatch.setattr(httpio, "STOP_GRACE", 0.3, raising=False)

    async def t():
        async with running(tmp_path, upstream, extra={"outbound": {"public_ip_check": {"url": None}}}) as (app, c, *_):
            assert (await _get(c, "idle")).status_code == 200  # the client's connection stays open
            t0 = time.monotonic()
            await asyncio.wait_for(app.stop(), 10)
            assert time.monotonic() - t0 < 5

            async def stopped():  # the harness stops it again
                pass
            app.stop = stopped

    run(t())


def test_out_of_open_files_does_not_lose_the_addresses(tmp_path, upstream, addresses, monkeypatch):
    async def go():
        async with running(tmp_path, upstream, extra=_cfg(upstream, "va", "vb")) as (app, *_):
            def none_left(name):
                raise outbound.OutOfFiles("too many open files")
            monkeypatch.setattr(outbound, "interface_ipv4", none_left)
            app.pool.refresh_addresses()
            assert [i.address for i in app.pool.ifaces] == ["127.0.0.1", "127.0.0.2"]
    run(go())


def test_an_address_check_without_a_free_file_says_so(monkeypatch):
    def full(*a, **k):
        raise OSError(errno.EMFILE, "Too many open files")
    monkeypatch.setattr(outbound.socket, "socket", full)
    with pytest.raises(outbound.OutOfFiles):
        outbound.interface_ipv4("lo")


def test_the_limit_of_open_files_is_raised_and_reported():
    old = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        low = min(512, old[1])
        resource.setrlimit(resource.RLIMIT_NOFILE, (low, old[1]))
        before, now = outbound.raise_file_limit(want=min(2048, old[1]))
        assert before == low and now == min(2048, old[1])
        assert outbound.open_files()["limit"] == now and outbound.open_files()["now"] > 0
        assert outbound.raise_file_limit(want=low) == (now, now)  # never lowered
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, old)
