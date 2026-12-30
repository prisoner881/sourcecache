import json
import logging
import time

import httpx

from sourcecache import events
from tests.test_e2e import run, running


def line(at, text, **more):
    return json.dumps({"at": at, "text": text, **more}) + "\n"


def test_events_of_several_files_newest_first_in_utc(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    a.write_text(line("2026-12-30T20:00:00Z", "scan of example.com started", program="scan", event="start")
                 + "not json\n" + line("2026-12-30T20:10:00Z", "bad level", level="loud") + "[1]\n")
    b.write_text(line("2026-12-30T15:05:00-05:00", "slow", program="scan", level="warning")
                 + line("2026-12-30T20:01:00", "no zone", program="other", level="error"))
    log = events.EventLog([a, b, tmp_path / "missing.jsonl"])
    d = log.query()
    assert [(e["at"], e["text"]) for e in d["events"]] == [
        ("2026-12-30T20:05:00.000Z", "slow"), ("2026-12-30T20:01:00.000Z", "no zone"),
        ("2026-12-30T20:00:00.000Z", "scan of example.com started")]
    assert d["levels"] == {"": 3, "sessions": 1, "warning": 2, "error": 1} and d["problems"] == []
    assert [e["text"] for e in log.query(level="warning", program="scan")["events"]] == ["slow"]
    assert log.query(level="warning")["programs"] == {"scan": 1, "other": 1}
    assert log.query(text="SCAN example")["total"] == 1 and log.query(level="sessions")["total"] == 1
    assert [e["text"] for e in log.query(limit=1, offset=1)["events"]] == ["no zone"]
    assert log.query(limit=1)["total"] == 3 and log.query(offset=9)["events"] == []
    d = log.query(since="2026-12-30T20:01:00Z", until="2026-12-30T15:04:59-05:00")   # both ends count, any zone
    assert [e["text"] for e in d["events"]] == ["no zone"]


def test_a_file_is_read_on_and_survives_being_set_aside(tmp_path, monkeypatch):
    p = tmp_path / "e.jsonl"
    log = events.EventLog([p])
    assert log.query()["total"] == 0
    p.write_text(line("2026-12-30T20:00:00Z", "one") + '{"at": "2026-12-30T20:00:01Z", ')
    assert log.query()["total"] == 1
    with open(p, "a") as f:
        f.write('"text": "two"}\n')  # the rest of the line that was still being written
    assert [e["text"] for e in log.query()["events"]] == ["two", "one"]
    monkeypatch.setattr(events, "MAX_BYTES", p.stat().st_size + 10)
    events.append(p, [{"at": "2026-12-30T20:00:02Z", "text": "three"}])
    assert (tmp_path / "e.jsonl.1").exists()
    assert [e["text"] for e in log.query()["events"]] == ["three", "two", "one"]


def test_the_handler_keeps_what_matters_and_writes_repeats_once(tmp_path, monkeypatch):
    p = tmp_path / "e.jsonl"
    log = logging.getLogger("test.events")
    log.setLevel(logging.INFO)
    h = events.EventHandler(p)
    log.addHandler(h)
    try:
        log.info("an ordinary line")
        log.info("running", extra={"event": "start"})
        for n in range(3):
            log.warning("host %d refused", n)
        monkeypatch.setattr(events, "SAME_FOR", 0.0)
        log.warning("host 9 refused")
        try:
            raise ValueError("why")
        except ValueError:
            log.exception("failed")
    finally:
        log.removeHandler(h)
    got = [(e["level"], e["event"], e["text"]) for e in map(json.loads, p.read_text().splitlines())]
    assert got == [("info", "start", "running"), ("warning", "", "host 0 refused"),
                   ("warning", "", "host 9 refused (2 more like this since the last entry)"),
                   ("error", "", "failed: ValueError: why")]
    at = json.loads(p.read_text().splitlines()[0])["at"]
    assert at.endswith("Z") and at[:13] == time.strftime("%Y-%m-%dT%H", time.gmtime())


def test_the_log_needs_the_token(tmp_path, upstream):
    p = tmp_path / "other.jsonl"
    p.write_text(line("2026-12-30T20:00:00Z", "<b>x</b>", program="tool"))

    async def t():
        extra = {"admin": {"token": "tok", "events": ["other.jsonl"]}}
        async with running(tmp_path, upstream, extra=extra) as (app, *_):
            host, port = app.admin.server.sockets[0].getsockname()[:2]
            async with httpx.AsyncClient(base_url=f"http://{host}:{port}", trust_env=False) as c:
                assert (await c.get("/logs.json")).status_code == 401
                h = {"Authorization": "Bearer tok"}
                d = (await c.get("/logs.json?program=tool&limit=x", headers=h)).json()
                assert [e["text"] for e in d["events"]] == ["<b>x</b>"]
                assert (await c.get("/logs.json?since=yesterday", headers=h)).status_code == 400
                page = await c.get("/logs")   # without the token: it holds no events
                assert page.status_code == 200 and "<b>x" not in page.text and "--bg:" in page.text
                assert 'href="/logs"' in (await c.get("/dashboard")).text
    run(t())
