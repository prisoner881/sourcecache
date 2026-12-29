"""Cache keys: normalised requests, and whether a request may be cached at all."""

from __future__ import annotations

import hashlib
from urllib.parse import parse_qsl, quote, urlencode

# Requests carrying any of these are forwarded but never cached: the answer may
# depend on the caller's credentials, and a key must never end up in the cache.
CREDENTIAL_HEADERS = frozenset({
    "authorization", "cookie",  # not proxy-authorization: that one is for sourcecache (a tool's name, uselog.py)
    "x-api-key", "x-apikey", "apikey", "api-key", "api_key", "x-auth-token", "x-key",
})
CREDENTIAL_PARAMS = frozenset({
    "key", "apikey", "api_key", "api-key", "token", "access_token", "auth", "apitoken",
    "secret", "password", "client_secret",
})


def has_credentials(headers: list[tuple[str, str]], query: str,
                    key_headers: tuple[str, ...] = (), key_params: tuple[str, ...] = ()) -> bool:
    """Credentials other than a paid source's own key (``key_headers``, ``key_params``), which are
    stripped from the cache key instead."""
    if any(k.lower() in CREDENTIAL_HEADERS and k.lower() not in key_headers for k, _ in headers):
        return True
    return any(k.lower() in CREDENTIAL_PARAMS and k.lower() not in key_params
               for k, _ in parse_qsl(query, keep_blank_values=True))


def carries_key(headers: list[tuple[str, str]], query: str,
                key_headers: tuple[str, ...], key_params: tuple[str, ...]) -> bool:
    """Whether the request carries the source's own key."""
    return (any(k.lower() in key_headers and v.strip() for k, v in headers)
            or bool(key_params) and any(k.lower() in key_params for k, _ in parse_qsl(query)))


def strip_params(query: str, names: tuple[str, ...]) -> str:
    """The query without a paid source's key parameters (and signatures, timestamps)."""
    if not names or not query:
        return query
    pairs = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if k.lower() not in names]
    return urlencode(pairs, quote_via=quote, safe="%/:")


def strip_json(body: bytes, fields: tuple[str, ...]) -> bytes | None:
    """A JSON POST body without its key fields, in a canonical form; None when it is not a JSON object."""
    import json
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return json.dumps({k: v for k, v in data.items() if k not in fields}, sort_keys=True,
                      separators=(",", ":")).encode()


def normalize(scheme: str, host: str, port: int | None, path: str, query: str) -> str:
    """Canonical form of a URL: lower-case host, default port dropped, query sorted.

    Sorting makes ``?q=x&output=json&exclude=expired`` and
    ``?exclude=expired&output=json&q=x`` the same request.
    """
    scheme = scheme.lower()
    host = host.lower().rstrip(".")
    netloc = host if port in (None, 0) or (scheme, port) in (("https", 443), ("http", 80)) else f"{host}:{port}"
    pairs = sorted(parse_qsl(query, keep_blank_values=True))
    q = urlencode(pairs, quote_via=quote, safe="%/:")
    return f"{scheme}://{netloc}{path or '/'}" + (f"?{q}" if q else "")


def _digest(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(8, "big"))
        h.update(p)
    return h.digest()


def http_key(normalized: str) -> bytes:
    return _digest(b"GET", normalized.encode())


def web_key(normalized: str) -> bytes:
    """A page fetched on the web port: kept apart from a source's answer for the same URL."""
    return _digest(b"WEB", normalized.encode())


def post_key(normalized: str, content_type: str, body: bytes) -> bytes:
    return _digest(b"POST", normalized.encode(), content_type.lower().split(";")[0].strip().encode(), body)


def dns_key(request: str) -> bytes:
    """``dns://zone/name/type``, lower case."""
    return _digest(b"DNS", request.encode())


def doh_post_key(normalized: str, body: bytes) -> bytes:
    """RFC 8484 POST: the 2-byte message ID differs per query, so it is zeroed."""
    return _digest(b"DOH", normalized.encode(), b"\0\0" + body[2:] if len(body) >= 2 else body)


def whois_key(server: str, query: str) -> bytes:
    return _digest(b"WHOIS", server.lower().encode(), query.strip().lower().encode())


def whois_request(server: str, query: str) -> str:
    return f"whois://{server.lower()}/{query.strip()}"
