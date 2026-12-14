"""What each source seems to do, learned from how it answers: an estimate, never a rule.

The cache database counts every upstream outcome per host, public IP and 10-minute slot
(table ``outcome``). From those counts this works out, per host, what its failures look like
(a rate limit per IP, a block, an outage, overload, flakiness) and, for limits, how many
answers one IP got before it was refused. Nothing here steers requests.

Outcomes: ok | limit (429, quota) | blocked (a listed status such as 403) | full (too many
connections) | server_error (5xx) | network (no connection, or no answer in time) | home (a
redirect to the home page) | challenge (a browser check) | other.
"""

from __future__ import annotations

import statistics
import time
from collections import Counter, defaultdict

SLOT = 600  # seconds per counting slot
DAY = 86400
RECENT = 3 * 3600  # an outage is judged on the last few hours
KINDS = {"http_429": "limit", "quota": "limit", "rate_limited": "limit", "whois": "limit", "blocked": "blocked",
         "home_redirect": "home", "pooler_full": "full", "connect_error": "network"}


def _window_start(slot: int, reset: tuple[int, int] | None) -> float:
    """Where the quota that ran out in ``slot`` began: the daily reset if known, else a day earlier."""
    end = slot + SLOT
    if reset is None:
        return end - DAY
    start = end - end % DAY + reset[0] * 3600 + reset[1] * 60
    return start if start < end else start - DAY


def _limits(by_ip: dict, reset, recorded_since: float) -> tuple[list[int], list[float]]:
    """(answers one IP got before each refusal, seconds until that IP answered again)."""
    counts, waits = [], []
    for slots in by_ip.values():
        previous = 0.0
        for s in sorted(x for x, c in slots.items() if c["limit"]):
            window = _window_start(s, reset)
            start = max(window, previous)
            n = sum(c["ok"] for x, c in slots.items() if start <= x <= s)
            if n and window >= recorded_since:  # else the count began part-way through the quota
                counts.append(n)
            again = min((x for x, c in slots.items() if x > s and c["ok"]), default=None)
            if n and again is not None:
                waits.append(float(again - s))
            previous = s + SLOT
    return counts, waits


def _confidence(counts: list[int]) -> str:
    if len(counts) < 3:
        return "low"
    spread = (max(counts) - min(counts)) / statistics.median(counts)
    return "good" if len(counts) >= 5 and spread <= 0.3 else "fair" if spread <= 0.5 else "low"


def _judge(by_ip: dict, reset, recorded_since: float, now: float) -> dict:
    total, recent = Counter(), Counter()
    for slots in by_ip.values():
        for s, c in slots.items():
            total.update(c)
            if s > now - RECENT:
                recent.update(c)
    every = sum(total.values())
    failed = total["server_error"] + total["network"]
    out = {"answers": total["ok"], "requests": every, "ips": len(by_ip), "outcomes": dict(total)}
    if total["challenge"] and not recent["ok"]:
        return out | {"verdict": "browser_check", "confidence": "good",
                      "text": "turns programs away with a browser check, whatever the IP"}
    refused = total["limit"] + total["blocked"]
    if refused and not total["ok"]:
        return out | {"verdict": "blocked", "confidence": "good" if len(by_ip) >= 5 else "low",
                      "text": f"refused all {refused} requests from {len(by_ip)} IP(s), none ever answered: "
                              f"a block, or a limit all our IPs share"}
    if total["limit"]:
        counts, waits = _limits(by_ip, reset, recorded_since)
        first = min(s for slots in by_ip.values() for s, c in slots.items() if c["limit"])
        limited = {ip for ip, slots in by_ip.items() if any(c["limit"] for c in slots.values())}
        others = any(c["ok"] for ip, slots in by_ip.items() if ip not in limited for s, c in slots.items() if s >= first)
        text = "rate limit per IP" if others else "rate limit (no other IP answered meanwhile: may be shared)"
        if counts:
            text += (f": about {statistics.median(counts):.0f} answers per IP"
                     f"{' per day' if reset else ' within a day'} (seen {min(counts)}-{max(counts)}, {len(counts)} time(s))")
        if waits:
            text += f"; a spent IP answered again within {min(waits) / 3600:.1f} h"  # when next asked: an upper bound
        return out | {"verdict": "limit_per_ip" if others else "limit", "confidence": _confidence(counts),
                      "limit": statistics.median(counts) if counts else None, "text": text}
    if not recent["ok"] and recent["home"]:
        return out | {"verdict": "offline", "confidence": "fair", "text": "every page redirects to its home page"}
    bad = recent["server_error"] + recent["network"]
    if not recent["ok"] and bad >= 3:
        last = max((s for slots in by_ip.values() for s, c in slots.items() if c["ok"]), default=None)
        return out | {"verdict": "outage", "confidence": "good" if bad >= 6 else "fair", "last_answer": last,
                      "text": f"outage: {bad} failures and no answer in the last {RECENT // 3600} h"}
    if total["full"] >= 3 and total["full"] >= 0.05 * every:
        return out | {"verdict": "overloaded", "confidence": "good" if total["full"] >= 10 else "fair",
                      "text": f"overloaded at times: full for {100 * total['full'] / every:.0f}% of requests"}
    if failed >= 3 and failed >= 0.05 * every:
        return out | {"verdict": "flaky", "confidence": "good" if every >= 100 else "fair",
                      "text": f"flaky: {100 * failed / every:.0f}% of requests failed"}
    if total["ok"]:
        most = max(sum(n for d, n in _per_day(slots).items() if d == day) for slots in by_ip.values()
                   for day in _per_day(slots))
        return out | {"verdict": "healthy", "confidence": "good" if total["ok"] >= 20 else "low",
                      "text": f"no limit seen, up to {most} answer{'s' if most != 1 else ''} a day to one IP"}
    return out | {"verdict": "unknown", "confidence": "low", "text": "too little to tell"}


def _per_day(slots: dict) -> Counter:
    days: Counter = Counter()
    for s, c in slots.items():
        days[s // DAY] += c["ok"]
    return days


def learn(rows, recorded_since: float, resets: dict | None = None, now: float | None = None) -> dict[str, dict]:
    """``rows``: (host, ip, slot, what, n). ``resets``: host -> daily reset (hour, minute) UTC, where configured."""
    now = time.time() if now is None else now
    hosts: dict = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    for host, ip, slot, what, n in rows:
        hosts[host][ip][slot][what] += n
    return {h: _judge(by_ip, (resets or {}).get(h), recorded_since, now) for h, by_ip in sorted(hosts.items())}
