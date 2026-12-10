"""How long an answer may live: the answer's own TTL, when it states one."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype


@dataclass
class HeaderTTL:
    seconds: float | None  # positive lifetime stated by the answer, if any
    no_store: bool  # no-store / no-cache / private / max-age=0


def _http_date(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def from_http_headers(headers: dict[str, str], now: float | None = None) -> HeaderTTL:
    """Read Cache-Control (s-maxage, max-age), Age and Expires. ``headers`` keys are lower case."""
    now = time.time() if now is None else now
    cc = headers.get("cache-control", "")
    directives: dict[str, str | None] = {}
    for part in cc.split(","):
        part = part.strip()
        if not part:
            continue
        name, _, val = part.partition("=")
        directives[name.strip().lower()] = val.strip().strip('"') or None

    no_store = any(d in directives for d in ("no-store", "no-cache", "private"))
    seconds: float | None = None
    for d in ("s-maxage", "max-age"):
        if d in directives:
            try:
                seconds = float(int(directives[d] or ""))
            except ValueError:
                continue
            break
    if seconds is not None:
        try:
            seconds -= max(0.0, float(int(headers.get("age", "0"))))
        except ValueError:
            pass
    elif "expires" in headers:
        exp = _http_date(headers.get("expires"))
        date = _http_date(headers.get("date")) or now
        seconds = (exp - date) if exp is not None else 0.0  # an unreadable Expires means "already expired"
    if seconds is not None and seconds <= 0:
        return HeaderTTL(None, True)
    return HeaderTTL(seconds, no_store)


@dataclass
class DnsInfo:
    ok: bool  # NOERROR or NXDOMAIN: an answer worth keeping
    negative: bool  # NXDOMAIN, or no records of the type asked for
    ttl: float | None  # lowest record TTL (SOA minimum for negative answers)
    reason: str = ""


def _negative_ttl(soa_ttl: float | None, soa_min: float | None) -> float | None:
    vals = [v for v in (soa_ttl, soa_min) if v is not None]
    return min(vals) if vals else None


def from_dns_wire(body: bytes) -> DnsInfo:
    try:
        msg = dns.message.from_wire(body)
    except Exception as e:  # dnspython raises many exception types for bad input
        return DnsInfo(False, False, None, f"unreadable DNS message: {type(e).__name__}")
    rcode = msg.rcode()
    if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        return DnsInfo(False, False, None, f"rcode {dns.rcode.to_text(rcode)}")
    if msg.flags & dns.flags.TC:
        return DnsInfo(False, False, None, "truncated")
    answer_ttls = [rr.ttl for rr in msg.answer]
    if rcode == dns.rcode.NOERROR and answer_ttls:
        return DnsInfo(True, False, float(min(answer_ttls)))
    soa_ttl = soa_min = None
    for rrset in msg.authority:
        if rrset.rdtype == dns.rdatatype.SOA and len(rrset):
            soa_ttl, soa_min = float(rrset.ttl), float(rrset[0].minimum)
    return DnsInfo(True, True, _negative_ttl(soa_ttl, soa_min))


def from_dns_json(body: bytes) -> DnsInfo:
    """Google / Cloudflare JSON API (``application/dns-json``)."""
    try:
        doc = json.loads(body)
    except ValueError:
        return DnsInfo(False, False, None, "not JSON")
    if not isinstance(doc, dict) or "Status" not in doc:
        return DnsInfo(False, False, None, "no Status field")
    status = doc.get("Status")
    if status not in (0, 3):
        return DnsInfo(False, False, None, f"rcode {status}")
    if doc.get("TC"):
        return DnsInfo(False, False, None, "truncated")
    answers = [a.get("TTL") for a in doc.get("Answer") or [] if isinstance(a, dict) and isinstance(a.get("TTL"), int)]
    if status == 0 and answers:
        return DnsInfo(True, False, float(min(answers)))
    soa_ttl = soa_min = None
    for a in doc.get("Authority") or []:
        if isinstance(a, dict) and a.get("type") == 6:
            soa_ttl = float(a.get("TTL", 0))
            fields = str(a.get("data", "")).split()
            if len(fields) == 7 and fields[6].isdigit():
                soa_min = float(fields[6])
    return DnsInfo(True, True, _negative_ttl(soa_ttl, soa_min))


def effective(source_ttl: float, max_ttl: float, *stated: float | None, min_ttl: float = 0.0) -> float:
    """The shortest of the source's TTL, the hard ceiling and any TTL the answer states.

    A stated TTL counts as at least ``min_ttl``, so an upstream's short max-age
    cannot cut the lifetime below that floor. The floor never raises the
    lifetime above the source's TTL or the hard ceiling.
    """
    ceiling = min(source_ttl, max_ttl)
    floor = min(max(0.0, min_ttl), ceiling)
    vals = [ceiling] + [max(s, floor) for s in stated if s is not None]
    return max(0.0, min(vals))
