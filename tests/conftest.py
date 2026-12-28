"""Fake upstream servers and a running sourcecache for end-to-end tests.

Three loopback addresses (127.0.0.1-3) stand in for three outbound
interfaces; the fake upstreams record which address each request came from.
"""

import json
import random
import socket
import socketserver
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import dns.message
import dns.rrset
import pytest


_given: set[int] = set()


def free_port() -> int:
    """Below the range the system hands to outgoing connections (32768 up), so that one of the
    tests' own connections cannot take the port before the server under test binds it. Never the
    same port twice: a test asks for several before it uses any."""
    while True:
        port = random.randint(20000, 32000)
        if port in _given:
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                _given.add(port)
                return port
            except OSError:
                continue


class Upstream:
    """Records every request: (client address, method, path, query)."""

    def __init__(self):
        self.log: list[tuple[str, str, str, str]] = []
        self.lock = threading.Lock()
        self.bot_paths: set[str] = set()  # paths answered with Cloudflare's "Just a moment..." page

    def count(self, path_part: str = "") -> int:
        with self.lock:
            return sum(1 for e in self.log if path_part in e[2] + "?" + e[3])

    def addresses(self, path_part: str = "") -> Counter:
        with self.lock:
            return Counter(e[0] for e in self.log if path_part in e[2] + "?" + e[3])


def make_handler(up: Upstream):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status, body: bytes, ctype="application/json", extra=()):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _common(self, body_in: bytes):
            parts = urlsplit(self.path)
            q = {k: v[-1] for k, v in parse_qs(parts.query).items()}
            client = self.client_address[0]
            with up.lock:
                up.log.append((client, self.command, parts.path, parts.query))
            if "slow" in q:
                time.sleep(float(q["slow"]))
            if client in q.get("slow_from", "").split(","):
                time.sleep(float(q["slow_s"]))
            if client in q.get("ratelimit_from", "").split(","):
                return self._send(429, b"slow down", "text/plain", [("Retry-After", "30")])
            if "busy" in q and up.count("busy=" + q["busy"]) == 1:  # busy for a moment: only the first request
                return self._send(503, b"busy", "text/plain")
            if "poll" in q:  # Cert Spotter's end of a list: "ask this again in an hour"
                return self._send(200, b"[]", extra=[("Retry-After", "3600")])
            if "burst" in q:  # one limit for all addresses: nothing for the first `burst` seconds
                with up.lock:
                    first = up.__dict__.setdefault("bursts", {}).setdefault(q["q"], time.monotonic())
                if time.monotonic() - first < float(q["burst"]):
                    return self._send(429, b"slow down", "text/plain", [("Retry-After", "0")])
            if parts.path in up.bot_paths:
                return self._send(403, b"<html><head><title>Just a moment...</title></head></html>", "text/html")
            if "big" in q:
                return self._send(200, b"x" * int(q["big"]), "text/html")
            if parts.path.startswith("/page"):  # a site's page
                return self._send(200, f"<html>page {parts.path} #{len(up.log)}</html>".encode(), "text/html")
            if "botcheck" in q:  # Vercel's "verifying your browser" page
                return self._send(429, b"<html>Security Checkpoint</html>", "text/html", [("x-vercel-mitigated", "challenge")])
            if client in q.get("forbid_from", "").split(","):  # a per-IP block
                return self._send(403, b"<html>Forbidden</html>", "text/html")
            if client in q.get("home_from", "").split(","):  # dnshistory's "go away"
                return self._send(301, b"", "text/html", [("Location", "/")])
            if client in q.get("tryagain_from", "").split(","):  # a quota message that says when
                return self._send(200, b"Rate limit reached. Please try again in 2 minutes.", "text/plain")
            if client in q.get("quota_from", "").split(","):  # a quota message with status 200 (HackerTarget)
                return self._send(200, b"API count exceeded - Increase Quota with Membership", "text/plain")
            if parts.path == "/dns-query" and self.command == "POST":
                qm = dns.message.from_wire(body_in)
                r = dns.message.make_response(qm)
                r.answer.append(dns.rrset.from_text(qm.question[0].name, 300, "IN", "A", "192.0.2.7"))
                return self._send(200, r.to_wire(), "application/dns-message")
            if parts.path.startswith(("/domain/", "/rdap/domain/")):
                if parts.path in up.__dict__.get("broken_paths", ()):  # the server's own error page, not RDAP's 404
                    return self._send(404, b"<!doctype html><title>HTTP Status 404</title>", "text/html;charset=utf-8")
                if parts.path.endswith("missing.test"):
                    return self._send(404, b"", "application/rdap+json")
                doc = {"objectClassName": "domain", "n": len(up.log)}
                if parts.path.endswith("linked.test"):  # a registry's answer naming the registrar's RDAP server
                    doc["links"] = [{"rel": "related", "type": "application/rdap+json",
                                     "href": "https://shop.registrar.test/rdap/domain/linked.test"}]
                return self._send(200, json.dumps(doc).encode(), "application/rdap+json")
            if "html" in q:
                return self._send(200, b"<html>error</html>", "text/html")
            if "O" in q and "crtsh_rows" in up.__dict__:  # crt.sh's web API with these rows
                return self._send(200, json.dumps(up.crtsh_rows).encode())
            extra = [("Cache-Control", f"max-age={q['maxage']}")] if "maxage" in q else []
            if "gzip" in q:
                import gzip
                body = gzip.compress(json.dumps([{"n": len(up.log)}]).encode())
                return self._send(200, body, "application/json", extra + [("Content-Encoding", "gzip")])
            self._send(200, json.dumps([{"n": len(up.log), "q": parts.query}]).encode(), extra=extra)

        def do_GET(self):
            self._common(b"")

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            self._common(self.rfile.read(n))

    return H


class WhoisUpstream(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr):
        self.log: list[tuple[str, bytes]] = []
        self.down = False  # True: close every connection without a word

        class H(socketserver.StreamRequestHandler):
            def handle(h):
                data = h.rfile.readline()
                client = h.client_address[0]
                self.log.append((client, data))
                q = data.decode().strip()
                if self.down:
                    return
                if q == "limited" and client == "127.0.0.1":
                    h.wfile.write(b"% Query rate limit exceeded. Try again later.\r\n")
                elif q.startswith("nomatch"):
                    h.wfile.write(f"No match for \"{q}\".\r\n".encode())
                else:
                    h.wfile.write(f"Domain Name: {q.upper()}\r\nRegistrar: Example\r\n".encode())

        super().__init__(addr, H)


@pytest.fixture
def upstream():
    up = Upstream()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(up))
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    up.port = srv.server_address[1]
    yield up
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def whois_upstream():
    srv = WhoisUpstream(("127.0.0.1", 0))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def pytest_addoption(parser):
    parser.addoption("--live", action="store_true", help="also run tests/live against the real sources")


def pytest_collection_modifyitems(config, items):
    if config.getoption("--live"):
        return
    skip = pytest.mark.skip(reason="live test: run with --live")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip)
