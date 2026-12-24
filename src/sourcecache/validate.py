"""Which answers are worth storing. Errors dressed up as successes are not."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import ttl as ttlmod
from .config import Source

NO_RDAP_SERVICE = b"No RDAP service is available"  # rdap.org's 404 for a TLD (.de, .cn, ...) without RDAP
FULL_PARSE_LIMIT = 16 * 2**20  # bigger JSON bodies get a structural check only


@dataclass
class Verdict:
    store: bool
    negative: bool = False  # a "not found" answer: kept for negative_ttl only
    reason: str = ""
    stated_ttl: float | None = None  # a TTL from the body itself (DNS records)


def _json_shape(body: bytes, want: str) -> str:
    """'' if the body is JSON of the wanted shape (object, array or either), else why not."""
    text = body.strip()
    if not text:
        return "empty body"
    opener, closer = text[:1], text[-1:]
    if want == "array" and (opener, closer) != (b"[", b"]"):
        return "not a JSON array"
    if want == "object" and (opener, closer) != (b"{", b"}"):
        return "not a JSON object"
    if want == "any" and (opener, closer) not in ((b"[", b"]"), (b"{", b"}")) and opener not in b'"0123456789-tfn':
        return "not JSON"
    if len(text) <= FULL_PARSE_LIMIT:
        try:
            json.loads(text)
        except ValueError:
            return "invalid JSON"
    return ""


def _rdap(body: bytes) -> str:
    why = _json_shape(body, "object")
    if why:
        return why
    if len(body) > FULL_PARSE_LIMIT:
        return ""
    doc = json.loads(body)
    if "errorCode" in doc and "objectClassName" not in doc:
        return f"RDAP error {doc.get('errorCode')}"
    if not any(k in doc for k in ("objectClassName", "rdapConformance", "services")):
        return "not an RDAP record"
    return ""


def _looks_like_html(headers: dict[str, str], body: bytes) -> bool:
    ctype = headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype in ("text/html", "application/xhtml+xml"):
        return True
    start = body[:512].lstrip().lower()
    return start.startswith((b"<!doctype html", b"<html"))


def html_error(source: Source, status: int, headers: dict[str, str], body: bytes) -> bool:
    """An HTML page from a source that answers in JSON, RDAP or crt.sh's formats: its server is at fault
    (rdap.nic.net.ng, 24 December 2026: Tomcat's 404 page for every .ng domain), whatever the status says."""
    return (source.validate in ("json", "json_array", "rdap", "crtsh") and status in (200, *source.negative_status)
            and _looks_like_html(headers, body))


def redirects_to_home_page(location: str, host: str | None, path: str | None) -> bool:
    """A redirect from a specific page to the same site's root: a soft refusal or "nothing here"
    (dnshistory.org answers blocked clients this way), not an answer worth keeping."""
    if host is None or path is None or path.strip("/") == "":
        return False
    loc = urlsplit(location.strip())
    same_site = not loc.netloc or (loc.hostname or "").lower().rstrip(".") == host.lower().rstrip(".")
    return same_site and loc.path.strip("/") == "" and not loc.query


def check(source: Source, status: int, headers: dict[str, str], body: bytes,
          host: str | None = None, path: str | None = None) -> Verdict:
    """Decide whether an upstream answer may be stored. ``headers`` keys are lower case.
    ``host`` and ``path`` are the request's, when known."""
    if source.validate == "web":
        return _web(source, status, headers, body)
    if status not in source.cache_status:
        return Verdict(False, reason=f"status {status} is not cached")
    if 300 <= status < 400:
        if "location" not in headers:
            return Verdict(False, reason=f"redirect {status} without Location")
        if redirects_to_home_page(headers["location"], host, path):
            return Verdict(False, reason=f"redirect {status} to the site's home page")
        return Verdict(True)
    if status in source.negative_status:
        # A JSON or RDAP API answers "not found" in its own format. An HTML page
        # (crt.sh sometimes sends Apache's 404 page for a valid query) is a
        # transient server error: caching it would hide real data for negative_ttl.
        if html_error(source, status, headers, body):
            return Verdict(False, reason=f"status {status} with an HTML error page")
        if source.validate == "rdap" and host == "rdap.org" and NO_RDAP_SERVICE in body[:4096]:
            return Verdict(True)  # about the whole TLD, not "this domain is not registered"
        return Verdict(True, negative=True)

    head = body[:4096].decode("utf-8", "replace")
    for pat in source.reject_body:
        if pat.search(head):
            return Verdict(False, reason=f"error text in body ({pat.pattern})")

    kind = source.validate
    if kind == "any":
        return Verdict(True)
    if kind == "json":
        why = _json_shape(body, "any")
    elif kind == "json_array":
        why = _json_shape(body, "array")
    elif kind == "rdap":
        why = _rdap(body)
    elif kind == "crtsh":
        # Searches (output=json) answer a JSON array; ?d=<id> answers a PEM certificate.
        # Errors come as HTML pages, sometimes with status 200.
        ctype = headers.get("content-type", "").split(";")[0].strip().lower()
        if _looks_like_html(headers, body):
            why = "HTML error page"
        elif "json" in ctype or body.lstrip()[:1] in (b"[", b"{"):
            why = _json_shape(body, "array")
        else:
            why = "" if body.strip() else "empty body"
    elif kind == "doh":
        ctype = headers.get("content-type", "").split(";")[0].strip().lower()
        info = ttlmod.from_dns_wire(body) if ctype == "application/dns-message" else ttlmod.from_dns_json(body)
        if not info.ok:
            return Verdict(False, reason=info.reason)
        return Verdict(True, negative=info.negative, stated_ttl=info.ttl)
    else:  # config.py rejects unknown kinds; be safe anyway
        why = f"unknown validator {kind}"
    return Verdict(not why, reason=why)


# Pages a bot-protection service serves instead of the site (Cloudflare, SiteGround, Imperva/Incapsula,
# DataDome, PerimeterX, Vercel, a generic "verifying" page): the same test as domainfinder's. The title
# "Just a moment..." is Cloudflare's challenge on any status.
BOT_TITLE = re.compile(rb"<title>\s*Just a moment\.\.\.\s*</title>", re.I)
BOT_MARK = re.compile(
    rb"challenges\.cloudflare\.com|/\.well-known/sgcaptcha|Attention Required! \| Cloudflare|_Incapsula_Resource"
    rb"|captcha-delivery\.com|px-captcha|request is being verified|Vercel Security Checkpoint", re.I)


def bot_check(status: int, headers: dict[str, str], body: bytes) -> bool:
    """A bot check's page, not the site's: a challenge header (Vercel, Cloudflare), Cloudflare's
    "Just a moment..." page, a challenge status (202, 403, 429, 503) carrying a protection service's
    challenge, or a short page that is nothing but one (a real page may embed a challenge widget)."""
    if status >= 400 and "challenge" in (headers.get("x-vercel-mitigated", "").lower(),
                                         headers.get("cf-mitigated", "").lower()):
        return True
    head = body[:20_000]
    if BOT_TITLE.search(head):
        return True
    if not BOT_MARK.search(head):
        return False
    return status in (202, 403, 429, 503) or (status == 200 and len(body) < 15_000)


def _web(source: Source, status: int, headers: dict[str, str], body: bytes) -> Verdict:
    """A site's page (the web port): every answer is the site's own, redirects to its home page and
    error pages included, except a bot check's page, a rate limit (429) and a server error (5xx)."""
    if bot_check(status, headers, body):
        return Verdict(False, reason="a bot check's page")
    if status not in source.cache_status:
        return Verdict(False, reason=f"status {status} is not cached")
    if 300 <= status < 400 and "location" not in headers:
        return Verdict(False, reason=f"redirect {status} without Location")
    return Verdict(True)
