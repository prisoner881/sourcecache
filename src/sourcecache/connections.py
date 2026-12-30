"""How many TCP connections sourcecache uses: from the tools to its ports (in), and from it to the outside (out).

Most outbound connections live for a moment, so each one is counted when it opens; how many are open at once is read
from the process's own sockets. DNS questions over UDP have no connection and are not counted.
"""

from __future__ import annotations

import os
import socket
import stat

ESTABLISHED, SYN_SENT, LISTEN = 1, 2, 10   # the kernel's TCP states


class Connections:
    def __init__(self) -> None:
        self.opened_in = 0    # since the start
        self.opened_out = 0

    def counted(self, handler):
        """The same connection handler for ``asyncio.start_server``, counting who connects."""
        async def run(reader, writer) -> None:
            self.opened_in += 1
            await handler(reader, writer)
        return run

    def watch(self, transport) -> None:
        """Counts the connections an httpx transport opens."""
        pool = transport._pool
        pool._network_backend = _Backend(pool._network_backend, self)

    @staticmethod
    def open_now() -> tuple[int, int]:
        """Connections open at this moment: (in, out). One the other side has closed no longer counts."""
        listening, ports = set(), []
        for name in os.listdir("/proc/self/fd"):
            try:
                fd = int(name)
                if not stat.S_ISSOCK(os.fstat(fd).st_mode):
                    continue
                with socket.socket(fileno=os.dup(fd)) as s:
                    if s.family not in (socket.AF_INET, socket.AF_INET6) or s.type != socket.SOCK_STREAM:
                        continue
                    state = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
                    port = s.getsockname()[1]
            except (OSError, ValueError):  # closed while we looked
                continue
            if state == LISTEN:
                listening.add(port)
            elif state in (ESTABLISHED, SYN_SENT):
                ports.append(port)
        into = sum(p in listening for p in ports)
        return into, len(ports) - into


class _Backend:
    """httpcore's network backend, with each connection it opens counted."""

    def __init__(self, inner, connections: Connections):
        self._inner = inner
        self._connections = connections

    async def connect_tcp(self, *args, **kwargs):
        stream = await self._inner.connect_tcp(*args, **kwargs)
        self._connections.opened_out += 1
        return stream

    async def connect_unix_socket(self, *args, **kwargs):
        return await self._inner.connect_unix_socket(*args, **kwargs)

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)
