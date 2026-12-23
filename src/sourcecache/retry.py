"""When may we ask again? Read a refusal's stated retry time from its headers or body.

Sources say it in many ways: Retry-After (seconds or an HTTP date), X-RateLimit-Reset /
RateLimit-Reset (seconds, or a Unix time), JSON fields (retry_after, reset_at, ...), or
plain text ("try again in 15 minutes", "Try again after: 22h18m2s", "retry after 2026-12-10 14:00 UTC"). ``stated``
returns (seconds from now, where it was found), or (None, "") when nothing is stated.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

MAX_WAIT = 24 * 3600.0  # nothing is believed beyond a day (daily quotas reset within one)

_UNITS = {"s": 1, "sec": 1, "second": 1, "seconds": 1, "secs": 1,
          "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
          "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600}
# one part of a duration: "15 minutes", or "22h" of "22h18m2s" (so a digit may follow the unit, a letter may not)
_PART = r"(\d+(?:\.\d+)?)\s*(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h)(?![a-z])"
_DURATION = re.compile("(?i)" + _PART)
_IN = re.compile(r"(?i)(?:try again|retry|wait|available again|resets?)\s+(?:in|after)(?:\s*:\s*|\s+)"
                 r"(" + _PART + r"(?:(?:\s*,\s*|\s+and\s+|\s*)" + _PART + r"){0,2})")
_AT = re.compile(r"(?i)(?:try again|retry|available again|resets?)\s+(?:at|after|on)\s+"
                 r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?\s*(?:Z|UTC|[+-]\d{2}:?\d{2})?"
                 r"|[A-Z][a-z]{2}, \d{1,2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT)")
_JSON_KEYS = ("retry_after", "retryAfter", "retry_after_seconds", "retry_in", "retryIn",
              "reset", "reset_at", "resetAt", "reset_time", "resetTime", "next_available")


def _clamp(seconds: float) -> float | None:
    if seconds is None or seconds != seconds:  # NaN
        return None
    return max(0.0, min(float(seconds), MAX_WAIT))


def _number_as_wait(v: float, now: float) -> float:
    """A bare number: an epoch (seconds or milliseconds) when it looks like one, else seconds."""
    if v > 1e12:
        return v / 1000.0 - now
    if v > 1e9:
        return v - now
    return v


def _when(text: str, now: float) -> float | None:
    text = text.strip()
    try:
        return parsedate_to_datetime(text).timestamp() - now
    except (TypeError, ValueError, IndexError, OverflowError):
        pass
    t = text.replace("UTC", "+00:00").replace("Z", "+00:00").replace(" +", "+").strip()
    try:
        dt = datetime.fromisoformat(t)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp() - now


def from_headers(headers: dict[str, str], now: float) -> tuple[float | None, str]:
    """``headers`` keys are lower case."""
    ra = headers.get("retry-after")
    if ra:
        ra = ra.strip()
        if re.fullmatch(r"\d+(\.\d+)?", ra):
            return _clamp(float(ra)), "Retry-After"
        w = _when(ra, now)
        if w is not None:
            return _clamp(w), "Retry-After"
    for name in ("x-ratelimit-reset-after", "ratelimit-reset", "x-ratelimit-reset", "x-rate-limit-reset"):
        v = headers.get(name)
        if v and re.fullmatch(r"\s*\d+(\.\d+)?\s*", v):
            n = float(v)
            return _clamp(n if name.endswith("after") or name == "ratelimit-reset" else _number_as_wait(n, now)), name
    return None, ""


def _from_json(doc, now: float, depth: int = 0) -> float | None:
    if depth > 3:
        return None
    if isinstance(doc, dict):
        for k in _JSON_KEYS:
            if k in doc:
                v = doc[k]
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    return _number_as_wait(float(v), now)
                if isinstance(v, str):
                    if re.fullmatch(r"\d+(\.\d+)?", v.strip()):
                        return _number_as_wait(float(v), now)
                    w = _when(v, now)
                    if w is not None:
                        return w
        for v in doc.values():
            if isinstance(v, (dict, list)):
                w = _from_json(v, now, depth + 1)
                if w is not None:
                    return w
    elif isinstance(doc, list):
        for v in doc[:5]:
            w = _from_json(v, now, depth + 1)
            if w is not None:
                return w
    return None


def from_body(body: bytes, now: float) -> tuple[float | None, str]:
    head = body[:8192]
    text = head.decode("utf-8", "replace")
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            w = _from_json(json.loads(body[:65536]), now)
        except ValueError:
            w = None
        if w is not None:
            return _clamp(w), "body (JSON)"
    m = _IN.search(text)
    if m:
        parts = _DURATION.findall(m.group(1))
        return _clamp(sum(float(n) * _UNITS[unit.lower()] for n, unit in parts)), "body (text)"
    m = _AT.search(text)
    if m:
        w = _when(m.group(1), now)
        if w is not None:
            return _clamp(w), "body (text)"
    return None, ""


def stated(headers: dict[str, str], body: bytes = b"", now: float | None = None) -> tuple[float | None, str]:
    """(seconds until we may ask again, where that came from); (None, "") when not stated."""
    now = time.time() if now is None else now
    w, where = from_headers(headers, now)
    if w is not None:
        return w, where
    return from_body(body, now)
