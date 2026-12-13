"""Minimal HTTP/1.1 reading and writing on asyncio streams (server side)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from http import HTTPStatus

MAX_HEAD = 64 * 1024
MAX_REQUEST_BODY = 16 * 2**20


class BadRequest(Exception):
    pass


@dataclass
class RequestHead:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]

    def header(self, name: str) -> str:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return ""

    @property
    def keep_alive(self) -> bool:
        conn = self.header("connection").lower()
        if self.version == "HTTP/1.0":
            return "keep-alive" in conn
        return "close" not in conn


STOP_GRACE = 5.0  # at shutdown, seconds for answers under way before connections are closed


async def stop_servers(servers: list[asyncio.Server]) -> None:
    """Stop listening, let answers under way finish for a moment, then close what is left: a tool's
    idle keep-alive connection must not hold up the shutdown."""
    for s in servers:
        s.close()
    waits = [asyncio.ensure_future(s.wait_closed()) for s in servers]
    if not waits:
        return
    _, pending = await asyncio.wait(waits, timeout=STOP_GRACE)
    if pending:
        for s in servers:
            if hasattr(s, "abort_clients"):  # Python 3.13+
                s.abort_clients()
        _, pending = await asyncio.wait(pending, timeout=2)
    for w in pending:
        w.cancel()


async def read_head(reader: asyncio.StreamReader, timeout: float | None = 300) -> RequestHead | None:
    """The request line and headers, or None when the client closed the connection."""
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
    except asyncio.IncompleteReadError as e:
        if not e.partial.strip():
            return None
        raise BadRequest("connection closed in the middle of a request") from None
    except asyncio.LimitOverrunError:
        raise BadRequest("request head too large") from None
    except (TimeoutError, ConnectionError):
        return None
    if len(raw) > MAX_HEAD:
        raise BadRequest("request head too large")
    lines = raw.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
        raise BadRequest(f"bad request line {lines[0][:100]!r}")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip():
            raise BadRequest(f"bad header line {line[:100]!r}")
        headers.append((name, value.strip()))
    return RequestHead(parts[0].upper(), parts[1], parts[2], headers)


async def read_body(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, head: RequestHead) -> bytes:
    if head.header("expect").lower() == "100-continue":
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        await writer.drain()
    te = head.header("transfer-encoding").lower()
    if "chunked" in te:
        out = bytearray()
        while True:
            line = await reader.readuntil(b"\r\n")
            try:
                n = int(line.split(b";")[0].strip(), 16)
            except ValueError:
                raise BadRequest("bad chunk size") from None
            if n == 0:
                while (await reader.readuntil(b"\r\n")) != b"\r\n":  # trailers
                    pass
                return bytes(out)
            if len(out) + n > MAX_REQUEST_BODY:
                raise BadRequest("request body too large")
            out += await reader.readexactly(n)
            await reader.readexactly(2)
    cl = head.header("content-length")
    if cl:
        try:
            n = int(cl)
        except ValueError:
            raise BadRequest("bad Content-Length") from None
        if n < 0 or n > MAX_REQUEST_BODY:
            raise BadRequest("request body too large")
        return await reader.readexactly(n)
    return b""


def reason_for(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "Unknown"


async def write_response(writer: asyncio.StreamWriter, status: int, headers: list[tuple[str, str]], body: bytes,
                         *, reason: str = "", keep_alive: bool = True, head_only: bool = False) -> None:
    lines = [f"HTTP/1.1 {status} {reason or reason_for(status)}"]
    skip = {"content-length", "connection", "transfer-encoding", "keep-alive"}
    for k, v in headers:
        if k.lower() not in skip and "\r" not in v and "\n" not in v:
            lines.append(f"{k}: {v}")
    if status not in (204, 304) and not 100 <= status < 200:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: keep-alive" if keep_alive else "Connection: close")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace"))
    if body and not head_only:
        writer.write(body)
    await writer.drain()


async def simple(writer: asyncio.StreamWriter, status: int, text: str, keep_alive: bool = False,
                 ctype: str = "text/plain; charset=utf-8", extra: list[tuple[str, str]] | None = None) -> None:
    await write_response(writer, status, [("Content-Type", ctype)] + (extra or []), text.encode(),
                         keep_alive=keep_alive)
