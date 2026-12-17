"""Command line: sourcecache <command> [-c CONFIG]."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from pathlib import Path

from . import __version__, certs, config as cfgmod
from .store import SQLiteStore

DEFAULT_CONFIG = "sourcecache.yaml"


def _config(path: str | None) -> cfgmod.Config:
    if path is None and Path(DEFAULT_CONFIG).exists():
        path = DEFAULT_CONFIG
    return cfgmod.load(path)


def cmd_serve(args) -> int:
    import os
    import tracemalloc

    from .app import serve
    if os.environ.get("SOURCECACHE_TRACEMALLOC"):
        tracemalloc.start(1)  # for /debug/memory; costs some speed and memory
    c = _config(args.config)
    asyncio.run(serve(c, check_public_ips=not args.no_ip_check))
    return 0


def cmd_init_ca(args) -> int:
    c = _config(args.config)
    if c.ca_cert.exists() and c.ca_key.exists():
        print(f"CA already exists: {c.ca_cert}")
        return 0
    certs.create_ca(c.ca_cert, c.ca_key)
    print(f"created CA certificate {c.ca_cert}\n        and key         {c.ca_key} (keep it private)")
    return 0


def cmd_trust_bundle(args) -> int:
    c = _config(args.config)
    bundle = certs.trust_bundle(c.ca_cert.read_bytes())
    if args.output:
        Path(args.output).write_bytes(bundle)
        print(f"wrote {args.output}: the system CAs plus the sourcecache CA")
    else:
        sys.stdout.buffer.write(bundle)
    return 0


def cmd_env(args) -> int:
    c = _config(args.config)
    if not c.proxy_listen:
        print("listen.proxy is not set", file=sys.stderr)
        return 1
    host, port = c.proxy_listen
    host = "127.0.0.1" if host in ("0.0.0.0", "") else ("[::1]" if host == "::" else host)
    bundle = args.bundle or "<path written by 'sourcecache trust-bundle -o'>"
    print("# Only for a process that asks nothing but sources: sourcecache refuses every other host,")
    print("# above all target websites. Otherwise give these to the tool's source requests alone.")
    print(f"export HTTPS_PROXY=http://{host}:{port}")
    print(f"export HTTP_PROXY=http://{host}:{port}")
    print(f"export SSL_CERT_FILE={bundle}         # httpx tools and hypermass")
    print(f"export REQUESTS_CA_BUNDLE={bundle}    # structurefinder (requests)")
    return 0


def cmd_check_interfaces(args) -> int:
    from .outbound import OutboundPool

    async def run() -> int:
        c = _config(args.config)
        pool = OutboundPool(c)
        await pool.start(check_public_ips=False)
        try:
            problems = await pool.check_public_ips() if c.public_ip_check_url else ["no public_ip_check.url"]
            for i in pool.ifaces:
                print(f"{i.name:16} {i.address or ('no address' if i.follow else 'default route'):18} -> {i.observed_public_ip or '?'}"
                      + (f" (expected {i.public_ip})" if i.public_ip else ""))
            for p in problems:
                print("problem:", p)
            return 1 if problems else 0
        finally:
            await pool.close()

    return asyncio.run(run())


def cmd_sources(args) -> int:
    c = _config(args.config)
    for s in c.sources:
        paths = f" paths={','.join(s.paths)}" if s.paths else ""
        print(f"{s.name:18} ttl={_dur(s.ttl):>4} neg={_dur(s.negative_ttl):>4} "
              f"limit={s.limits.concurrency}/{s.limits.interval:g}s  {', '.join(s.hosts)}{paths}")
    print(f"{'whois':18} ttl={_dur(c.whois_ttl):>4} neg={_dur(c.whois_negative_ttl):>4} "
          f"limit={c.whois_limits.concurrency}/{c.whois_limits.interval:g}s  "
          + (", ".join(f"{li.listen[0]}:{li.listen[1]}->{li.server}" for li in c.whois_listeners) or "no listeners"))
    return 0


def _dur(sec: float) -> str:
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if sec >= n and sec % n == 0:
            return f"{int(sec // n)}{unit}"
    return f"{sec:g}s"


def _with_store(args, fn):
    async def run():
        c = _config(args.config)
        st = await SQLiteStore(c.database).open()
        try:
            return await fn(st)
        finally:
            await st.close()
    return asyncio.run(run())


def cmd_prune(args) -> int:
    from .config import keep_by_source, keep_expired
    c = _config(args.config)
    keep, own = keep_expired(c), keep_by_source(c)
    n = _with_store(args, lambda st: st.prune(keep_expired=keep, keep_by_source=own))
    print(f"deleted {n} answers that expired more than {keep / 86400:g} days ago"
          + "".join(f"; {k}: {v / 86400:g} days" for k, v in sorted(own.items())))
    return 0


def cmd_purge(args) -> int:
    if not (args.source or args.host or args.all):
        print("give --source, --host or --all", file=sys.stderr)
        return 2
    n = _with_store(args, lambda st: st.purge(source=args.source, host=args.host, everything=args.all))
    print(f"deleted {n} answers")
    return 0


def cmd_stats(args) -> int:
    stats = _with_store(args, lambda st: st.stats())
    if args.json:
        print(json.dumps({k: v.__dict__ for k, v in stats.items()}, indent=2))
        return 0
    print(f"{'source':18} {'entries':>8} {'stored':>10} {'raw':>10} {'hits':>8} {'expired':>8}")
    for name, s in sorted(stats.items()):
        print(f"{name:18} {s.entries:8} {_mb(s.bytes_stored):>10} {_mb(s.bytes_raw):>10} {s.hits:8} "
              f"{s.expired_unpruned:8}")
    return 0


def _mb(n: int) -> str:
    return f"{n / 2**20:.1f}MiB"


def cmd_import_domainfinder(args) -> int:
    from .importer import import_domainfinder

    async def run(st):
        return await import_domainfinder(args.path, _config(args.config), st, dry_run=args.dry_run)

    imported, skipped = _with_store(args, run)
    verb = "would import" if args.dry_run else "imported"
    print(f"{verb} {sum(imported.values())} answers")
    for name, n in imported.most_common():
        print(f"  {name:18} {n:8}")
    print(f"skipped {sum(skipped.values())}")
    for why, n in skipped.most_common():
        print(f"  {why:42} {n:8}")
    return 0


def cmd_limits(args) -> int:
    """Hosts not accepting requests yet from some public IP, and recent refusals (local time)."""
    import time as _time

    def local(t: float) -> str:
        return _time.strftime("%Y-%m-%d %H:%M:%S %Z", _time.localtime(t))

    async def run(st):
        return (await st.availability(), await st.refusals(_time.time() - args.hours * 3600, limit=args.events),
                await learned(_config(args.config), st))

    from .service import learned
    avail, events, sources = _with_store(args, run)
    print("What each source seems to do (learned from its answers; an estimate):")
    for host, v in sources.items():
        print(f"  {host:28} {v['text']}  [confidence: {v['confidence']}; {v['requests']} requests]")
    if not sources:
        print("  (nothing counted yet)")
    print()
    print("Unavailable now (host, public IP / interface, until, why):")
    for a in avail:
        print(f"  {a['host']:28} {a['ip_key']:18} {a['interface']:10} until {local(a['available_at'])}  {a['reason']}")
    if not avail:
        print("  (none)")
    print(f"\nRefusals in the last {args.hours:g} h (newest first, at most {args.events}):")
    for e in events:
        print(f"  {local(e['at'])}  {e['host']:28} {e['public_ip'] or e['interface']:15} {e['kind']:13} "
              f"{e['status'] or '':>3}  retry {local(e['retry_at'])} ({e['retry_from']})  {(e['detail'] or '')[:60]}")
    if not events:
        print("  (none)")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sourcecache", description=__doc__)
    p.add_argument("--version", action="version", version=f"sourcecache {__version__}")
    p.add_argument("-c", "--config", help=f"configuration file (default: ./{DEFAULT_CONFIG} if present)")
    p.add_argument("-v", "--verbose", action="count", default=0)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="run the cache")
    s.add_argument("--no-ip-check", action="store_true", help="skip the start-up public IP check")
    s.set_defaults(fn=cmd_serve)
    sub.add_parser("init-ca", help="create the private CA (once)").set_defaults(fn=cmd_init_ca)
    s = sub.add_parser("trust-bundle", help="write the system CAs plus the sourcecache CA, for the tools")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=cmd_trust_bundle)
    s = sub.add_parser("env", help="print the environment settings that point a tool at sourcecache")
    s.add_argument("--bundle", help="path of the trust bundle")
    s.set_defaults(fn=cmd_env)
    sub.add_parser("check-interfaces", help="show the public IP of every outbound interface").set_defaults(
        fn=cmd_check_interfaces)
    sub.add_parser("sources", help="list the cached sources and their TTLs").set_defaults(fn=cmd_sources)
    sub.add_parser("prune", help="delete expired answers now").set_defaults(fn=cmd_prune)
    s = sub.add_parser("purge", help="delete cached answers")
    s.add_argument("--source")
    s.add_argument("--host")
    s.add_argument("--all", action="store_true")
    s.set_defaults(fn=cmd_purge)
    s = sub.add_parser("import-domainfinder", help="seed the cache from domainfinder's cache file")
    s.add_argument("path", help="domainfinder's cache, e.g. ~/domainfinder/domainfinder-cache.sqlite")
    s.add_argument("--dry-run", action="store_true", help="count what would be imported; write nothing")
    s.set_defaults(fn=cmd_import_domainfinder)

    s = sub.add_parser("limits", help="rate limits: hosts unavailable from some public IP, and recent refusals")
    s.add_argument("--hours", type=float, default=24.0, help="refusals from the last N hours (default 24)")
    s.add_argument("--events", type=int, default=50, help="at most this many refusals (default 50)")
    s.set_defaults(fn=cmd_limits)

    s = sub.add_parser("stats", help="what the cache holds")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_stats)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not args.verbose:
        logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per upstream request otherwise
    try:
        return args.fn(args) or 0
    except (cfgmod.ConfigError, FileNotFoundError, FileExistsError, RuntimeError, ValueError) as e:
        print(f"sourcecache: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
