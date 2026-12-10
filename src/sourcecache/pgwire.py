"""A minimal PostgreSQL client: enough for crt.sh's public, read-only guest database.

Why not psycopg: libpq cannot choose the local address or device of its socket, and
sourcecache must send every request through its configured outbound interfaces. This
speaks the wire protocol (version 3) over a stream that OutboundPool.open_tcp opened:
startup without a password (crt.sh's guest needs none), then parameterised queries with
the extended protocol (Parse/Bind/Execute, text in and out), no SSL.
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass


class PgError(Exception):
    """An ErrorResponse from the server, or a protocol failure."""

    def __init__(self, message: str, code: str = "", fatal: bool = False):
        super().__init__(message)
        self.code = code
        self.fatal = fatal  # the connection cannot be used any more


@dataclass
class Result:
    columns: list[str]
    rows: list[list[str | None]]  # text values; None for NULL


def _msg(kind: bytes, payload: bytes) -> bytes:
    return kind + struct.pack("!i", len(payload) + 4) + payload


def _cstr(s: str) -> bytes:
    return s.encode() + b"\0"


def _error_fields(payload: bytes) -> dict[str, str]:
    out = {}
    for part in payload.split(b"\0"):
        if part:
            out[part[:1].decode()] = part[1:].decode("utf-8", "replace")
    return out


class PgConnection:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader, self.writer = reader, writer
        self.broken = False

    @classmethod
    async def start(cls, reader, writer, user: str, database: str, application_name: str = "sourcecache",
                    timeout: float = 15.0) -> "PgConnection":
        conn = cls(reader, writer)
        params = b"".join(_cstr(k) + _cstr(v) for k, v in (
            ("user", user), ("database", database), ("application_name", application_name),
            ("client_encoding", "UTF8"))) + b"\0"
        writer.write(struct.pack("!ii", len(params) + 8, 196608) + params)
        await writer.drain()
        await asyncio.wait_for(conn._until_ready(startup=True), timeout)
        return conn

    async def _read(self) -> tuple[bytes, bytes]:
        head = await self.reader.readexactly(5)
        kind, length = head[:1], struct.unpack("!i", head[1:])[0]
        return kind, await self.reader.readexactly(length - 4)

    async def _until_ready(self, startup: bool = False) -> Result:
        columns: list[str] = []
        rows: list[list[str | None]] = []
        error: PgError | None = None
        while True:
            kind, p = await self._read()
            if kind == b"R":
                code = struct.unpack("!i", p[:4])[0]
                if code != 0:
                    self.broken = True
                    raise PgError(f"the server asks for authentication (method {code}); only passwordless "
                                  f"guest access is supported", fatal=True)
            elif kind == b"T":
                n = struct.unpack("!h", p[:2])[0]
                pos, columns = 2, []
                for _ in range(n):
                    end = p.index(b"\0", pos)
                    columns.append(p[pos:end].decode())
                    pos = end + 1 + 18  # table oid, column, type oid, size, modifier, format
            elif kind == b"D":
                n = struct.unpack("!h", p[:2])[0]
                pos, row = 2, []
                for _ in range(n):
                    size = struct.unpack("!i", p[pos:pos + 4])[0]
                    pos += 4
                    if size < 0:
                        row.append(None)
                    else:
                        row.append(p[pos:pos + size].decode("utf-8", "replace"))
                        pos += size
                rows.append(row)
            elif kind == b"E":
                f = _error_fields(p)
                error = PgError(f.get("M", "error"), f.get("C", ""), fatal=startup or f.get("S") == "FATAL")
                if error.fatal:
                    self.broken = True
                    raise error
            elif kind == b"Z":
                if error:
                    raise error
                return Result(columns, rows)
            # S (parameter status), K (backend key), N (notice), 1/2/3/n/s/C: nothing to keep

    async def query(self, sql: str, params: list[str], timeout: float) -> Result:
        """One statement with text parameters ($1, $2, ...); rows come back as text."""
        if self.broken:
            raise PgError("connection is broken", fatal=True)
        bind = (_cstr("") + _cstr("") + struct.pack("!h", 0) + struct.pack("!h", len(params))
                + b"".join(struct.pack("!i", len(v.encode())) + v.encode() for v in params)
                + struct.pack("!h", 0))
        self.writer.write(
            _msg(b"P", _cstr("") + _cstr(sql) + struct.pack("!h", 0))
            + _msg(b"B", bind)
            + _msg(b"D", b"P" + _cstr(""))
            + _msg(b"E", _cstr("") + struct.pack("!i", 0))
            + _msg(b"S", b""))
        try:
            await self.writer.drain()
            return await asyncio.wait_for(self._until_ready(), timeout)
        except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError) as e:
            self.broken = True  # a half-read reply cannot be resynchronised
            raise PgError(f"{type(e).__name__}: {e}".strip(": "), fatal=True) from e

    async def close(self) -> None:
        try:
            if not self.broken:
                self.writer.write(_msg(b"X", b""))
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), 2)
        except (OSError, asyncio.TimeoutError):
            pass
