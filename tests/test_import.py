import asyncio
import json
import sqlite3
import time
import zlib

from sourcecache import config, keys
from sourcecache.importer import import_domainfinder
from sourcecache.store import Entry, SQLiteStore

NOW = 1_800_000_000.0
HOUR, DAY = 3600, 86400
RDAP = '{"objectClassName": "domain", "ldhName": "EXAMPLE.COM"}'
HTML404 = '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head><title>404 Not Found</title>'


def df_cache(path, rows):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, t REAL, v BLOB)")
    for k, t, v in rows:
        db.execute("INSERT INTO kv VALUES (?,?,?)", (k, t, zlib.compress(json.dumps(v).encode(), 6)))
    db.commit()
    db.close()


def resp(status, text, ctype="application/json", **extra):
    return {"status": status, "url": "", "text": text, "headers": {"content-type": ctype, **extra}}


def run(tmp_path, rows, before=None, raw=None):
    df_cache(tmp_path / "df.sqlite", rows)
    c = config.parse({"database": {"path": "cache.sqlite"}, **(raw or {})}, base_dir=tmp_path)

    async def t():
        st = await SQLiteStore(c.database).open()
        try:
            for e in before or []:
                await st.put(e)
            out = await import_domainfinder(tmp_path / "df.sqlite", c, st, now=NOW)
            rows_ = await st._run(lambda: st._conn().execute(
                "SELECT source, request, status, negative, fetched_at, expires_at, body FROM cache_entry").fetchall())
            return out, {r[1]: r for r in rows_}
        finally:
            await st.close()
    return asyncio.run(t())


def test_import_applies_sourcecache_rules(tmp_path):
    rows = [
        ("GET https://rdap.arin.net/registry/ip/8.8.8.8", NOW - 2 * DAY, resp(200, RDAP)),          # rdap_ip 7d: kept
        ("GET https://rdap.verisign.com/com/v1/domain/old.com", NOW - 4 * DAY, resp(200, RDAP)),    # expired: kept to stand in
        ("GET https://rdap.verisign.com/com/v1/domain/older.com", NOW - 95 * DAY, resp(200, RDAP)),  # 95 days old: past keep_for
        ("GET https://rdap.verisign.com/com/v1/domain/new.com", NOW - HOUR, resp(200, RDAP)),
        ("GET https://rdap.org/domain/x.com", NOW - HOUR,
         {"status": 302, "url": "", "text": "", "headers": {"location": "https://rdap.verisign.com/com/v1/domain/x.com"}}),
        ("GET https://crt.sh/?q=a.com&output=json", NOW - HOUR, resp(404, HTML404, "text/html")),  # HTML 404: refused
        ("GET https://crt.sh/?output=json&q=b.com", NOW - HOUR, resp(200, "[]")),
        ("GET https://api.unlisted.test/reversens/?ns=x&apikey=SECRET", NOW - HOUR, resp(200, "{}")),  # not a source
        ("GET https://api.gleif.org/api/v1/lei-records?api_key=SECRET", NOW - HOUR, resp(200, "{}")),
        ("GET https://api.gleif.org/api/v1/x", NOW - HOUR, resp(429, "slow down")),
        ("GET https://rdap.verisign.com/com/v1/domain/gone.com", NOW - 10 * 60, resp(404, "", "application/rdap+json")),
        ("GET https://www.example.com/", NOW - HOUR, resp(200, "<html>")),
        ("dns example.com A", NOW - HOUR, ["1.2.3.4"]),
    ]
    (imported, skipped), stored = run(tmp_path, rows)
    assert imported == {"rdap_ip": 1, "rdap_domain": 4, "crtsh": 1}
    assert skipped["expired too long ago to stand in for a failed lookup"] == 1
    assert stored["GET https://rdap.verisign.com/com/v1/domain/old.com"][5] == NOW - 4 * DAY + 3 * DAY  # expired
    assert skipped["credentials in the URL"] == 1
    assert skipped["host or path not cached"] == 2
    assert any(k.startswith("not cacheable: status 404 with an HTML") for k in skipped)
    assert any(k.startswith("not cacheable: status 429") for k in skipped)

    ip = stored["GET https://rdap.arin.net/registry/ip/8.8.8.8"]
    assert ip[4] == NOW - 2 * DAY and ip[5] == NOW - 2 * DAY + 7 * DAY and ip[6] == RDAP.encode()
    assert stored["GET https://rdap.org/domain/x.com"][2] == 302
    gone = stored["GET https://rdap.verisign.com/com/v1/domain/gone.com"]
    assert gone[3] == 1 and gone[5] == NOW - 10 * 60 + HOUR
    assert "GET https://crt.sh/?output=json&q=b.com" in stored  # key normalised: query order


def test_import_keeps_newer_answers_and_charset(tmp_path):
    norm = keys.normalize("https", "rdap.verisign.com", None, "/com/v1/domain/held.com", "")
    newer = Entry(key=keys.http_key(norm), source="rdap_domain", host="rdap.verisign.com", request=f"GET {norm}",
                  status=200, headers=[], body=b'{"objectClassName": "domain", "fresh": true}',
                  fetched_at=NOW - 60, expires_at=NOW + DAY)
    rows = [
        ("GET https://rdap.verisign.com/com/v1/domain/held.com", NOW - HOUR, resp(200, RDAP)),
        ("GET https://data.iana.org/rdap/x.json", NOW - HOUR, resp(200, '{"services": "café"}',
                                                                      "application/json; charset=iso-8859-1")),
    ]
    (imported, skipped), stored = run(tmp_path, rows, before=[newer])
    assert skipped["cache already holds a newer answer"] == 1
    assert b"fresh" in stored[f"GET {norm}"][6]
    assert stored["GET https://data.iana.org/rdap/x.json"][6] == '{"services": "café"}'.encode("iso-8859-1")


def page(hops, status, text, ctype="text/html"):
    return {"hops": [{"url": u, "status": st, "location": loc} for u, st, loc in hops],
            "resp": {"status": status, "url": hops[-1][0], "text": text, "headers": {"content-type": ctype}}}


def test_pages_and_crtsh_database_searches_are_imported(tmp_path):
    rows = [
        ("PAGE http://acme.example/", NOW - DAY, page(
            [("http://acme.example/", 301, "https://www.acme.example/"), ("https://www.acme.example/", 200, "")],
            200, "<html>Acme</html>")),
        ("PAGE https://old.example/", NOW - 95 * DAY, page([("https://old.example/", 200, "")], 200, "<html>old</html>")),
        ("PAGE https://bot.example/", NOW - DAY, page([("https://bot.example/", 403, "")], 403,
                                                      "<html><title>Just a moment...</title></html>")),
        ("PAGE https://big.example/", NOW - DAY, page([("https://big.example/", 200, "")], 200, "x" * 600_000)),
        ("CTDB 50000 " + json.dumps({"O": "Acme, Inc.", "exclude": "expired"}, sort_keys=True), NOW - 4 * DAY,
         [{"id": 7, "name_value": "Acme, Inc.", "common_name": "www.acme.example", "result_count": 1}]),
    ]
    (imported, skipped), stored = run(tmp_path, rows, raw={"listen": {"web": "127.0.0.1:3129"}})
    assert imported == {"web": 2, "crtsh (database searches)": 1}
    hop = stored["GET http://acme.example/"]
    assert hop[0] == "web" and hop[2] == 301 and hop[6] == b""  # each redirect hop, as the web port keeps it
    final = stored["GET https://www.acme.example/"]
    assert final[2] == 200 and final[6] == b"<html>Acme</html>" and final[5] == NOW - DAY + 30 * DAY
    ct = stored["GET https://crt.sh/?O=Acme%2C%20Inc.&exclude=expired&limit=50000&output=json"]
    assert json.loads(ct[6])[0]["id"] == 7 and ct[5] == NOW - 4 * DAY + 3 * DAY  # expired: kept to stand in
    assert skipped["web: not cacheable: a bot check's page"] == 1 and skipped["web: page may be cut off"] == 1
    # the same answers as live requests would find them
    from sourcecache import keys
    assert keys.web_key(keys.normalize("https", "www.acme.example", None, "/", "")) in {
        k for k in (await_keys(tmp_path))}


def await_keys(tmp_path):
    db = sqlite3.connect(tmp_path / "cache.sqlite")
    try:
        return [r[0] for r in db.execute("SELECT key FROM cache_entry")]
    finally:
        db.close()
