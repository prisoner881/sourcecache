"""Which tool asked what, for the tools that say who they are.

A tool names itself with the user part of the proxy address (``http://dnschecker@127.0.0.1:3128``, as
``/discover?as=dnschecker`` gives it); clients send that as Proxy-Authorization. With ``use_log`` set, each
of its requests is one JSON line: time, tool, source, host, a short key of the question, and how it was
answered. Nothing else of the request is kept, and requests without a name are not logged. It is a label
for statistics, not a permission: anyone may use any name, and a password is ignored.
"""

from __future__ import annotations

import base64
import binascii
import contextvars
import json
import logging
import re
import time
from pathlib import Path

log = logging.getLogger(__name__)

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CALLER: contextvars.ContextVar[str] = contextvars.ContextVar("caller", default="")  # per client connection


def caller(authorization: str) -> str:
    """The name in a Proxy-Authorization header, or ""."""
    kind, _, value = authorization.strip().partition(" ")
    if kind.lower() != "basic":
        return ""
    try:
        user = base64.b64decode(value.strip(), validate=True).decode("utf-8").partition(":")[0]
    except (binascii.Error, ValueError):
        return ""
    return user if NAME.fullmatch(user) else ""


class UseLog:
    def __init__(self, path: Path | None):
        self._path = path
        self._file = None

    def add(self, source: str, host: str, key: bytes | None, state: str) -> None:
        name = CALLER.get()
        if not name or self._path is None:
            return
        try:
            if self._file is None:
                self._file = open(self._path, "a", encoding="utf-8", buffering=1)
            self._file.write(json.dumps({"at": round(time.time(), 3), "tool": name, "source": source, "host": host,
                                         "key": key.hex()[:24] if key else None, "state": state}) + "\n")
        except OSError as e:
            log.warning("use_log %s cannot be written (%s): off until the next start", self._path, e)
            self._path = None

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
