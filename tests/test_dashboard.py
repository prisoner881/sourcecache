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
            assert rows[0]["opened_in"] >= 1 and rows[0]["opened_out"] == 1 and rows[1]["opened_out"] == 0
            assert rows[0]["open_in"] >= 1 and rows[0]["open_out"] >= 0
            app.admin.dashboard._last["bytes_in"] = 10**15  # an interface that starts again from 0
            app.admin.dashboard.note()
            assert app.admin.dashboard.notes[-1][6] == 0
        async with running(tmp_path, upstream) as (app, *_):
            assert len(app.admin.dashboard.notes) == 3
            app.admin.dashboard.notes[0][0] = int(time.time()) - 2 * 86400
        async with running(tmp_path, upstream) as (app, *_):
            assert len(app.admin.dashboard.notes) == 2  # older than a day: left out
        old = {"fields": dashboard.FIELDS[:10], "notes": [[int(time.time()) - 60, *range(9)]]}  # before 0.27
        (tmp_path / "cache.sqlite.dashboard.json").write_text(json.dumps(old))
        async with running(tmp_path, upstream) as (app, *_):
            assert [r[1:] for r in app.admin.dashboard.notes] == [[*range(9), None, None, None, None]]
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
                            "columns": ["Name", "Done"], "rows": [["<b>a</b>", 12]], "details": []}
            assert all(x["note"].startswith("no figures: ") and not x["rows"] for x in p[1:]) and len(p) == 5
    run(t())


def test_details_of_a_row(tmp_path, upstream):
    card = {"title": "Jobs", "columns": ["Name"], "rows": [["first"], ["second"], ["third"]], "details": ["first", "second", "third"]}
    (tmp_path / "jobs.json").write_text(json.dumps(card))
    (tmp_path / "short.json").write_text(json.dumps({**card, "details": ["first"]}))
    (tmp_path / "out.json").write_text(json.dumps({**card, "details": ["../secret", "second", "third"]}))
    (tmp_path / "secret.json").write_text('{"secret": 1}')
    (tmp_path / "jobs.d").mkdir()
    (tmp_path / "out.d").mkdir()
    (tmp_path / "jobs.d" / "first.json").write_text('{"title": "First", "parts": []}')
    (tmp_path / "jobs.d" / "second.json").write_text("[1")
    (tmp_path / "jobs.d" / "other.json").write_text("{}")

    async def t():
        extra = {"admin": {"token": "tok", "panels": ["jobs.json", "short.json", "out.json"]}}
        async with running(tmp_path, upstream, extra=extra) as (app, c, ports, _):
            panels = json.loads(await app.admin.dashboard.figures())["panels"]
            assert [p["details"] for p in panels] == [["first", "second", "third"], [], []]
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{ports['admin']}") as a:
                async def ask(card, row, token="tok"):
                    return await a.get("/dashboard/detail.json", params={"card": card, "row": row},
                                       headers={"Authorization": f"Bearer {token}"})
                r = await ask(0, "first")
                assert r.status_code == 200 and r.json() == {"title": "First", "parts": []}
                assert (await ask(0, "first", "wrong")).status_code == 401
                # broken, not written yet, not on the card, no way out of the folder, no such card
                for card, row in ((0, "second"), (0, "third"), (0, "other"), (0, "../secret"), (2, "../secret"),
                                  (1, "first"), (9, "first"), (-1, "first"), ("x", "first"), ("", "")):
                    assert (await ask(card, row)).status_code == 404, (card, row)
    run(t())


def test_buttons_of_a_row(tmp_path, upstream):
    (tmp_path / "jobs.json").write_text(json.dumps({"columns": ["Name"], "rows": [["a"], ["b"]], "details": ["a", "b"]}))
    (tmp_path / "jobs.d").mkdir()
    (tmp_path / "jobs.d" / "a.json").write_text(json.dumps({"actions": [{"name": "stop", "label": "Stop"}]}))
    (tmp_path / "jobs.d" / "b.json").write_text("{}")

    async def t():
        async with running(tmp_path, upstream, extra={"admin": {"panels": ["jobs.json"]}}) as (app, c, ports, _):
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{ports['admin']}") as a:
                async def ask(method="POST", card="0", row="a", action="stop", **headers):
                    return await a.request(method, "/dashboard/action.json", headers=headers,
                                           params={"card": card, "row": row, "action": action})
                here = f"http://127.0.0.1:{ports['admin']}"
                assert (await ask("GET")).status_code == 404
                # another site, one whose name points here, and a page without an origin of its own
                for h in ({"Origin": "https://evil.example"}, {"Origin": "null"},
                          {"Origin": "http://evil.example", "Host": "evil.example"}):
                    assert (await ask(**h)).status_code == 403
                    assert (await a.post("/purge?all=1", headers=h)).status_code == 403
                for bad in ({"action": "erase"}, {"row": "b"}, {"row": "../a"}, {"row": "c"}, {"card": "7"}, {"card": "x"}):
                    assert (await ask(**bad)).status_code == 404, bad
                assert not (tmp_path / "jobs.d" / "actions").exists()
                r = await ask(Origin=here)
                f = tmp_path / "jobs.d" / "actions" / "a.json"
                assert r.status_code == 202 and json.loads(f.read_text())["action"] == "stop"
                assert (await ask()).status_code == 409          # one at a time
                f.write_text(json.dumps({"action": "stop", "state": "done", "text": "Stopped.", "updated": time.time()}))
                assert (await ask("GET")).json()["text"] == "Stopped."
                assert (await ask()).status_code == 202          # a new wish once the last one is done
    run(t())


def test_the_tiles_columns_have_fixed_widths():
    """The tables are drawn again every ten seconds: a column must not follow the text it holds."""
    import re
    text = dashboard.page().decode()
    calls = re.findall(r' grid\("([\w-]+)".*?w:\[([\d,]+)\]\}\)', text)
    assert {name for name, _ in calls} == {"t-src", "t-ip", "t-rest", "t-key"} == set(re.findall(r'grid\("(t-[\w-]+)"', text))
    assert ".fixed{table-layout:fixed" in text and "forEach(e=>e.remove());\n D.panels" not in text


def test_every_tile_of_another_program_can_be_sorted():
    """A click on a column's title sorts by what a value means; the focus and the order survive the redraw every ten seconds."""
    text = dashboard.page().decode()
    start = text.index("function panels(){")
    panels = text[start:text.index("// the details of one row", start)]
    assert "reorder(p.title,i,num(i)?-1:1)" in panels and "inOrder(p.rows,...so)" in panels and "dataset.col" in panels
    assert "p.details[p.rows.indexOf(r)]" in panels  # the details belong to the row, wherever it is shown
    assert 'keep("sc-order"' in text
