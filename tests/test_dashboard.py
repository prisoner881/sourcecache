"""The dashboard: the page, its figures, the minutes behind the graphs and the cards of other programs."""
import asyncio
import json
import time

import httpx

from sourcecache import dashboard
from tests.test_e2e import run, running


def test_the_page_and_its_figures(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, ports, _):
            for _ in range(2):
                await c.get("https://crt.sh/?q=dash&output=json")
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{ports['admin']}") as a:
                r = await a.get("/")
                assert (r.status_code, r.headers["location"]) == (302, "/dashboard")
                p = await a.get("/dashboard")
                assert p.status_code == 200 and p.headers["content-type"] == "text/html; charset=utf-8"
                assert "default-src 'none'" in p.headers["content-security-policy"]
                assert "http://" not in p.text.replace("http://www.w3.org/", "") and "https://" not in p.text  # nothing from outside
                r = await a.get("/dashboard.json")
                d = r.json()
                assert "access-control-allow-origin" not in r.headers  # no other site's script may read it
            s = next(x for x in d["sources"] if x["name"] == "crtsh")
            assert (s["requests"], s["hits"], s["upstream"], s["entries"]) == (2, 1, 1, 1)
            assert d["totals"]["requests"] == 2 and d["totals"]["hits"] == 1
            assert d["database"]["entries"] == 1 and d["database"]["file"] > 0 and d["database"]["disk_free"] > 0
            assert [i["name"] for i in d["interfaces"]] == ["lo0", "lo1", "lo2"]
            assert d["history"]["fields"][0] == "at" and d["panels"] == []
    run(t())


def test_with_a_token_the_page_comes_empty_and_the_figures_need_it(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream, extra={"admin": {"token": "tok"}}) as (app, c, ports, _):
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{ports['admin']}") as a:
                assert (await a.get("/dashboard")).status_code == 200
                assert (await a.get("/dashboard.json")).status_code == 401
                assert (await a.get("/dashboard.json", headers={"Authorization": "Bearer tok"})).status_code == 200
    run(t())


def test_the_figures_do_not_count_the_answers_each_time(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, *_):
            d, counts, real = app.admin.dashboard, [], app.store.stats

            async def stats(hits=True):
                counts.append(hits)
                return await real(hits)
            app.store.stats = stats
            await asyncio.gather(*(d.figures() for _ in range(5)))
            d._shared = (float("-inf"), b"")
            await d.figures()
            assert counts == [False]  # once, and from the index
    run(t())


def test_a_minute_holds_what_changed_and_survives_a_restart(tmp_path, upstream):
    async def t():
        async with running(tmp_path, upstream) as (app, c, *_):
            await c.get("https://crt.sh/?q=one&output=json")
            app.admin.dashboard.note()
            await c.get("https://crt.sh/?q=one&output=json")
            app.admin.dashboard.note()
            rows = [dict(zip(dashboard.FIELDS, r)) for r in app.admin.dashboard.notes]
            assert [(r["requests"], r["hits"], r["upstream"]) for r in rows] == [(1, 0, 1), (1, 1, 0)]
            app.admin.dashboard._last["bytes_in"] = 10**15  # an interface that starts again from 0
            app.admin.dashboard.note()
            assert app.admin.dashboard.notes[-1][6] == 0
        async with running(tmp_path, upstream) as (app, *_):
            assert len(app.admin.dashboard.notes) == 3
            app.admin.dashboard.notes[0][0] = int(time.time()) - 2 * 86400
        async with running(tmp_path, upstream) as (app, *_):
            assert len(app.admin.dashboard.notes) == 2  # older than a day: left out
        (tmp_path / "cache.sqlite.dashboard.json").write_text('{"fields": ["at"], "notes": 5}')
        async with running(tmp_path, upstream) as (app, *_):
            assert not app.admin.dashboard.notes
        (tmp_path / "cache.sqlite.dashboard.json").write_text("not json")
        async with running(tmp_path, upstream) as (app, *_):
            assert not app.admin.dashboard.notes
    run(t())


def test_cards_of_other_programs(tmp_path, upstream):
    good = {"title": "Jobs", "updated": 5, "facts": [["Running", 3]], "columns": ["Name", "Done"], "rows": [["<b>a</b>", 12]]}
    (tmp_path / "good.json").write_text(json.dumps(good))
    (tmp_path / "bad.json").write_text("[1")
    (tmp_path / "list.json").write_text("[]")
    (tmp_path / "big.json").write_text(json.dumps({"note": "x" * dashboard.PANEL_BYTES}))

    async def t():
        extra = {"admin": {"panels": ["good.json", "bad.json", "list.json", "big.json", "missing.json"]}}
        async with running(tmp_path, upstream, extra=extra) as (app, *_):
            p = json.loads(await app.admin.dashboard.figures())["panels"]
            assert p[0] == {"title": "Jobs", "updated": 5.0, "note": "", "facts": [["Running", "3"]],
                            "columns": ["Name", "Done"], "rows": [["<b>a</b>", 12]]}
            assert all(x["note"].startswith("no figures: ") and not x["rows"] for x in p[1:]) and len(p) == 5
    run(t())
