"""The refresh override: "nothing fetched before this time".

A tool asks for fresh data when a target organization has just changed (bought or sold, a new
registrar) and the cached answers, though unexpired, may be out of date. sourcecache then fetches
again any answer it stored before the given time, stores the new one, and serves that: repeats of the
same question later in the run, and other tools asking meanwhile, get the new copy, so a run refreshes
each answer once. Rotation, rate limits and rests still apply; when the fresh fetch fails, the old copy
is given, marked STALE.

How a tool asks:

* HTTP (source port and web port): ``X-Source-Cache-Fresh-After: <time>`` (Unix seconds, or ISO 8601
  such as ``2026-12-22T18:00:00Z``): a run sends its start time on every request. The standard request
  directives work too, as on any cache: ``Cache-Control: no-cache`` (fetched before now) and
  ``Cache-Control: max-age=<n>`` (fetched more than n seconds ago).
* WHOIS through the source port: the same header on the ``CONNECT whois.server:43`` request.
* DNS listener: EDNS option 65432 (local-use range) holding the time as 8 bytes, Unix milliseconds.
"""

from __future__ import annotations

import re
import struct
import time
from datetime import datetime

HEADER = "X-Source-Cache-Fresh-After"
DNS_OPTION = 65432


def parse_time(value: str) -> float | None:
    value = value.strip()
    if not value:
        return None
    try:
        t = float(value)
    except ValueError:
        try:
            t = datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return min(t, time.time())  # never "after the future": that would refetch forever


def from_headers(headers: list[tuple[str, str]]) -> float | None:
    """The refresh time a request asks for, or None for ordinary caching."""
    after: float | None = None
    for k, v in headers:
        name = k.lower()
        if name == HEADER.lower():
            t = parse_time(v)
            if t is not None:
                after = t if after is None else max(after, t)
        elif name == "cache-control":
            low = v.lower()
            if "only-if-cached" in low:
                continue
            if re.search(r"(?:^|,)\s*no-cache\s*(?:,|$)", low):
                after = time.time()
            m = re.search(r"(?:^|,)\s*max-age\s*=\s*(\d+)", low)
            if m:
                t = time.time() - int(m.group(1))
                after = t if after is None else max(after, t)
    return after


def from_dns(query) -> float | None:
    """The refresh time in a DNS question's EDNS option, or None."""
    if getattr(query, "edns", -1) < 0:
        return None
    for o in query.options:
        if o.otype == DNS_OPTION:
            data = getattr(o, "data", b"")
            if len(data) == 8:
                return min(struct.unpack("!Q", data)[0] / 1000.0, time.time())
    return None


def dns_option(after: float):
    import dns.edns
    return dns.edns.GenericOption(DNS_OPTION, struct.pack("!Q", int(after * 1000)))


def outdated(entry, after: float | None) -> bool:
    """Whether a stored answer must be fetched again for this request."""
    return entry is not None and after is not None and entry.fetched_at < after
