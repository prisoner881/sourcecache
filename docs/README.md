# sourcecache

A shared cache for the rate-limited public sources used by structurefinder, domainfinder, dnschecker, mailchecker and hypermass. It serves **sources only**: it never fetches, relays or caches the websites of the domains being examined.

sourcecache answers repeated questions from its cache and spreads the rest across a list of outbound network interfaces. It caches every source the tools use without an API key: crt.sh, RDAP, WHOIS, GLEIF, IANA, DNS over HTTPS, SEC, Wikidata and 20 more ([SOURCES.md](SOURCES.md)).

Version: see [CHANGELOG.md](CHANGELOG.md). Status: 0.0.1, first release. Tested with local fake upstreams; not yet run against the live sources.

```mermaid
flowchart LR
  subgraph tools[Tools]
    py[structurefinder<br/>domainfinder<br/>dnschecker<br/>mailchecker]
    hm[hypermass]
  end
  py -- source requests only --> proxy
  hm -- hostname overrides --> tls
  hm -- hostname overrides --> whois
  subgraph sc[sourcecache]
    proxy[proxy :3128]
    tls[TLS :443]
    whois[WHOIS :43 listeners]
    cache[(SQLite cache)]
    pool[outbound pool]
  end
  proxy --> cache
  tls --> cache
  whois --> cache
  cache -- miss --> pool
  pool --> i1[interface 1] & i2[interface 2] & i3[interface n]
  i1 & i2 & i3 --> src[public sources]
  proxy -. refused .-x targets[target websites, everything else]
```

## Install

Python 3.12 or newer (Ubuntu 26.04 LTS ships a suitable version).

```bash
git clone https://github.com/prisoner881/sourcecache && cd sourcecache
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # or: pip install -e '.[dev]' for the tests
```

Or let `start-venv.sh` do it. It activates the project's virtual environment (`.venv`), creating it and installing sourcecache with the test extras the first time. Source it rather than running it, so the environment stays active in your shell:

```bash
source start-venv.sh        # from anywhere: source ~/sourcecache/start-venv.sh
deactivate                  # to leave the venv
```

## Quick start

```bash
cp docs/sourcecache.example.yaml sourcecache.yaml   # then edit: interfaces, listeners
sourcecache init-ca                                  # once: creates ca/sourcecache-ca.pem and .key
sourcecache trust-bundle -o ca/trust-bundle.pem      # system CAs + sourcecache CA, for the tools
sourcecache check-interfaces                         # each interface's public IP
sourcecache serve
```

`sourcecache` reads `./sourcecache.yaml` when it exists; `-c FILE` names another. Paths in the file are relative to the file.

## Pointing the tools at it

**Sources only.** sourcecache refuses every host that is not a source: a CONNECT gets a 403, a plain-HTTP request gets a closed connection (so that no refusal can be mistaken for the site's answer), and the host is logged once and counted as `(refused)` in `sourcecache stats`. Fetching a target's own website is active collection; it has nothing to do with sourcecache. Keyed sources are refused too, and go out directly.

**The four Python tools.** They fetch target websites as well as sources, so do not set proxy variables for the whole tool: its website checks would fail. Only the tool's source requests may be given the proxy, which needs a setting in each tool (not there yet, see [HANDOFF.md](HANDOFF.md)). For a process that asks nothing but sources, `sourcecache env --bundle <path>` prints:

```bash
export HTTPS_PROXY=http://sourcecache-host:3128
export HTTP_PROXY=http://sourcecache-host:3128
export SSL_CERT_FILE=/path/to/trust-bundle.pem        # domainfinder, dnschecker, mailchecker (httpx)
export REQUESTS_CA_BUNDLE=/path/to/trust-bundle.pem   # structurefinder (requests ignores SSL_CERT_FILE)
```

**hypermass (hostname overrides).** Don't set proxy variables for hypermass: its probe and crawl clients follow them too, and target probes must not go through a proxy. Instead, map the cached hostnames to the TLS listener with Kubernetes `hostAliases` (or `/etc/hosts`), and set `SSL_CERT_FILE` to the trust bundle. The listener picks the certificate from SNI and the upstream from the Host header. hypermass's RDAP plugin skips certificate checks (`InsecureSkipVerify`), so it needs no bundle.

```yaml
hostAliases:
  - ip: 10.0.5.20                 # the sourcecache host's listen.tls address
    hostnames: [crt.sh, rdap.org, api.gleif.org, data.iana.org, api.certspotter.com, api.subdomain.center,
                api.hackertarget.com, index.commoncrawl.org, grep.app, ip.thc.org, rapiddns.io, dnshistory.org]
```

`sourcecache sources` lists every cached host. RDAP registry hosts (`rdap.verisign.com`, `rdap.arin.net`, …) are matched by patterns (`rdap.*`, `*.rdap.*`, …) and only for RDAP paths. With hostname overrides, each one hypermass uses must be listed.

**WHOIS (port 43).** A tool that can open its WHOIS connections through a proxy needs no setup: `CONNECT whois.verisign-grs.com:43` on the proxy port is answered from the cache, for any server. For other tools: WHOIS ignores proxy settings and doesn't name the server in the query. So each `whois.listeners` entry stands in for one server, on an address of its own: point the server's name at that address. Servers without a listener are asked directly and aren't cached.

### DNS sources

Some DNS zones are really databases. For the zones under `dns.zones` (Team Cymru's IP-to-network lookups, `asn.cymru.com`) sourcecache asks the zone's own name servers directly, from the outbound interfaces in turn, and caches the answers for their records' TTL. A public resolver would ask from its own address. Two ways in:

- **DNS over HTTPS** through the proxy: nothing to set up. `dnschecker --dns doh` with the variables from `sourcecache env` uses it.
- **A DNS listener** (UDP and TCP): set `dns.listeners` and point the tool's resolver at it. All other questions are asked at `dns.forward` (default: the system's resolver) and cached too, see below. Tools' `--resolver` options take an address without a port, so this needs port 53, which Linux reserves for root: see `net.ipv4.ip_unprivileged_port_start`. Use an address such as `127.0.0.2:53`; systemd-resolved already has `127.0.0.53:53`. Do not listen on an address others can reach: it would be an open resolver.

If a zone's servers do not answer, refuse or fail, the question goes to the ordinary resolver.

**Ordinary names.** The listener also caches answers for all other names, for exactly their records' TTL (at most `dns.max_ttl`, default `7d`; no 1-day floor). "No such name" is kept for the zone's negative TTL, at most 3 hours; failures are not kept. sourcecache asks only the ordinary resolver for them, never the domain's own name servers. Questions with a client subnet, without recursion, or of an unusual kind are relayed and not cached.


**Questions for one particular server.** Some checks must ask a domain's own nameservers (is the answer authoritative?) or its registry's (what does the delegation say?), not a resolver. A question to the DNS listener carrying EDNS option 65431 (2 bytes port, 4 bytes IPv4 address) is put to that server itself, from the outbound interfaces in turn, and its reply is returned as the server gave it (flags, authority section) and cached per server for its records' shortest TTL (at most `dns.max_ttl`; a reply without records an hour). The option is echoed back, so the tool knows sourcecache asked; when the server cannot be asked, the answer is SERVFAIL (or, for `dns.stale_for`, the last reply). `/stats` counts these as `dns_direct`.
## Outbound interfaces

Every interface in `outbound.interfaces` carries traffic. For each upstream host, a request goes to the interface with the fewest requests in flight to that host, then to the one that has waited longest. That rotates evenly while each interface keeps to the source's limits on its own (`limits.concurrency` and `limits.interval` apply per host and per interface). With three interfaces, crt.sh at `interval: 1s` sees three requests a second, one from each address. `weight: 2` gives an interface twice the share.

When a source answers 429 (or a WHOIS rate-limit text), that interface rests for that host for `Retry-After` (or `outbound.default_cooldown`), and the request is retried at once on another interface. If every interface is resting, the tool gets the 429, or sourcecache's own 429 with `Retry-After`. Connection failures fail over too. Timeouts (for sources with a `stall` time: the third) and 5xx errors go back to the tool unchanged, because they mean the source itself is struggling.

**Routing.** Binding a source address only selects the address. Linux still routes by the main table unless each interface has its own policy route:

```bash
ip route add default via 10.20.1.1 dev vlan201 table 201
ip rule add from 10.20.1.10 table 201
ip route add default via 10.20.2.1 dev vlan202 table 202
ip rule add from 10.20.2.10 table 202
```

`bind_device: true` also pins the socket to the device (`SO_BINDTODEVICE`). Since Linux 5.7 this needs no privileges. With it, each request leaves through its interface's own routes, so interfaces that get their addresses and default routes from DHCP need no `ip rule` policy routing: give each interface's default route its own metric. See [netplan-vlans.example.yaml](netplan-vlans.example.yaml) for VLAN subinterfaces set up that way.

At start-up, `serve` asks `public_ip_check.url` which public address each interface appears as. It refuses to start (`enforce: true`) if one differs from its `public_ip` or two share one, for example a firewall that maps every VLAN to the same address. `sourcecache check-interfaces` runs the same check alone.

## Cache behaviour

- **Lifetime.** An answer is stored for the shortest of: the source's `ttl` (`negative_ttl` for "not found"), the TTL the answer states (`Cache-Control: max-age`/`s-maxage`, `Expires`, or DNS record TTLs), and `cache.max_ttl` (at most 30 days). A stated TTL counts as at least `cache.min_ttl` (default `1d`; a source's `min_ttl` overrides it), so a CDN's `max-age=13` cannot shrink a 1-day source to seconds. The floor never lengthens a lifetime past the source's own `ttl`/`negative_ttl`. While the source answers, it is **never** served after that.
- **RDAP servers learned from answers.** A registrar's RDAP server named in a registry's RDAP answer (`related` link), and a registry's named in IANA's RDAP bootstrap file, is a source from then on, whatever its host name: only RDAP lookups under the named base path (`domain/`, `entity/`, `nameserver/`), so the host's website stays refused. Learned servers are kept in the database across restarts.
- **Stale answers when a lookup fails.** An expired answer is kept until it is `cache.keep_for` old (default `90d`, at most `120d`), counted from when it was fetched: each source keeps it its `keep_for` minus its `ttl` after expiry (crt.sh and domain RDAP 87 days, WHOIS and other 7-day sources 83, web pages 60). A source's own `stale_for` (a time after expiry, at most `90d`) overrides that, and `cache.stale_for` instead sets one time after expiry for every source. Then the pruner deletes it. When a fresh lookup fails (the source cannot be reached, refuses or rests on every interface, or answers 5xx or 429), the last answer stands in, marked `X-Source-Cache: STALE` with `Age` and `Warning: 110 - "Response is Stale"`. WHOIS does the same (a failed, empty or rate-limited server), and so do ordinary DNS names: when the resolver fails or says SERVFAIL, an answer that expired at most `dns.stale_for` (default `1d`) ago, with a 30 s TTL (RFC 8767).
- **What is stored.** GET answers with status 200, redirects and "not found" answers (404/410, and Entra's 400 for unknown tenants), after a per-source check. crt.sh must return a JSON array, RDAP a valid record, DoH a NOERROR or NXDOMAIN answer, and HackerTarget's quota messages are refused. 429s, 5xx errors, timeouts and rate-limit replies are never stored.
- **Not cached.** Requests with credentials other than a paid source's own key (Authorization, Cookie or API-key headers; `key`, `apikey`, `token` and similar query parameters), Range requests, methods other than GET, and paths no source covers on a host a source names. They are still sent through the balanced interfaces. DoH POSTs are the one cached POST: keyed on the query, with the message ID ignored.
- **Keys.** The normalised URL: lower-case host, default port dropped, query parameters sorted, headers ignored. `?q=x&output=json` and `?output=json&q=x` are the same request.
- **Merging.** Identical requests in flight share one upstream fetch. A fetch carries on after the tool gives up (mailchecker waits only 20 s for crt.sh), so the next attempt is a hit.
- **Fresh data on request (refresh override).** When a target organization has just changed (bought or sold, a new registrar), a tool can ask for every answer fresh. Any answer stored before the given time is fetched again, stored and served. Repeats later in the run, and other tools asking meanwhile, get the new copy, so each answer is refreshed once per run. Rotation, rate limits and rests still apply; if the fresh fetch fails, the old copy is given, marked `STALE`. How a tool asks:
  - HTTP (source port and web port): `X-Source-Cache-Fresh-After: <time>` on every request of the run (Unix seconds, or ISO 8601 like `2026-12-22T18:00:00Z`). The header is not sent on to the source. The standard `Cache-Control: no-cache` (fetched before now) and `max-age=<n>` work too.
  - WHOIS through the source port: the same header on the `CONNECT <server>:43` request.
  - DNS listener: EDNS option 65432 with the time as 8 bytes, Unix milliseconds.
  - `/stats` counts these per source as `refreshed`.
- **Paid APIs: bought once, shared.** For a paid source (SecurityTrails, WhoisXML reverse WHOIS, DomainTools Iris, ViewDNS; Certspotter's optional key too), the caller's key goes to the source but is left out of the cache key and the database: query parameters (`key_params`), headers (`key_headers`) or top-level fields of a JSON POST body (`key_json`), along with DomainTools' signatures and timestamps. One paid answer then serves every tool for 7 days, and stands in after that like any other. Error answers that come with status 200 (quota, bad key) are not stored. A key's quota is the key's, not an IP's, so a refusal is not tried from other addresses (`max_tries: 1`); the host rests instead.
- **Only from the cache.** A request with `Cache-Control: only-if-cached` gets the stored answer (fresh, or expired and still kept, marked `STALE`) and never goes upstream; a 504 marked `X-Source-Cache: NOT-CACHED` when there is none.
- **Response headers.** `X-Source-Cache: HIT|MISS|SHARED|BYPASS|ERROR|STALE|NOT-CACHED; source=<name>`, plus `Age` on hits and stale answers.
- **`no-store`.** By default, `Cache-Control: no-store`/`no-cache` from a source is ignored and a positive `max-age` still shortens the TTL. Public APIs often send these headers for reasons unrelated to how long the data stays valid. `honor_no_store: true` on a source changes that.

## Configuration

See [sourcecache.example.yaml](sourcecache.example.yaml) and the built-in defaults in `src/sourcecache/data/defaults.yaml`. Keys in your file override the defaults section by section, key by key. Sources merge by `name`: name a built-in source to change any of its keys, or add `enabled: false` to drop it. New sources are matched before the built-in ones. Durations: `30d`, `12h`, `10m`, `15s`, `500ms`. Sizes: `512MiB`.

| Source key | Meaning |
|---|---|
| `hosts` | Host patterns (`*` wildcards). CONNECTs to these hosts are decrypted. |
| `paths` | Path patterns; empty means every path. A request belongs to the first source whose hosts and paths match. |
| `ttl`, `negative_ttl` | Upper bounds for answers and "not found" answers. |
| `validate` | `any`, `json`, `json_array`, `rdap`, `doh`, `crtsh` (JSON arrays and certificate downloads; HTML error pages refused). |
| `reject_body` | Regular expressions; a 2xx body matching one is not stored. |
| `negative_status` | Statuses treated as "not found" (default 404, 410). |
| `limits`, `host_limits` | `{concurrency, interval}` per upstream host and per interface; `total_interval` spaces requests to the host over all interfaces together (a site's `Crawl-delay`); `host_limits` overrides for single hosts. |
| `cache_post` | Cache POSTs keyed on their body (read-only APIs only). |
| `honor_no_store` | Respect `no-store` / `no-cache` from the source. |
| `rate_limit_status`, `rate_limit_home_redirect` | Statuses (e.g. `[403]`) or a redirect to the site's home page that mean "this IP is blocked": the request moves to the next interface, like a 429. Set for the scraped sources. |
| `rate_limit_reset_utc` | A daily quota's reset time, `"HH:MM"` UTC: a refused IP rests until the next one (HackerTarget: `"01:10"`). |
| `retry_status` | Statuses the source gives when it is busy for a moment (e.g. `[503]`): the request is sent once more after 2 seconds. |
| `host_backoff` | How long the host first rests on every interface after refusing all that were tried without stating a time, in place of `outbound.host_backoff`; doubles like it. For limits that pass quickly. |
| `rate_limit_body`, `rate_limit_cooldown` | Regular expressions for answers that mean "quota spent for this IP" although the status is not 429 (HackerTarget answers 200). Such an answer rests that interface for that host (`rate_limit_cooldown`, default `outbound.default_cooldown`) and the request moves to the next interface. |
| `user_agent` (also top-level, for every source) | Sent upstream when the tool's User-Agent is missing or a generic library default (curl, python-httpx, python-requests, …). A descriptive User-Agent from the tool is kept. SEC and Wikidata refuse generic ones. Keep it in your local `sourcecache.yaml`: it usually holds a name and email. |
| `stall` | No answer after this long (RDAP 8s, DNS over HTTPS 4s): the request is sent again from another interface, twice at most. The last one may take `outbound.read_timeout`. Not set: no second request. |
| `min_ttl` | Floor on TTLs the source states (overrides `cache.min_ttl`, default `1d`); `0s` lets the source's headers or DNS TTLs shorten lifetimes freely. |

## Rate limits: recorded per source and public IP

With `listen.use_log: <file>`, each request of a tool that names itself is one JSON line there: time, tool, source, host, a short key of the question, and how it was answered (`HIT`, `MISS`, ...). Two tools with the same key asked the same thing. `/discover?as=NAME` gives a tool the addresses with its name in them; requests without a name are not logged.

**Limits that count all addresses together.** Some services count a whole network, not one address, and several of their hosts together. List them under `outbound.shared_limits`: `name: {hosts: [...], interval: 12s, max_wait: 60s}`. All the hosts then have one pace over all interfaces, a refusal is not tried again from another address and rests every host of the group, and a queue longer than `max_wait` is answered 429 with `Retry-After`. `servers: ["*.example.com"]` adds every `rdap.*` or `whois.*` host whose name leads (CNAME) to such a server. GoDaddy and Wikidata are built in; your settings override theirs key by key, and `godaddy: null` switches one off. `interface: NAME` asks from that outbound interface only, for a service that wants to know a client by one address; while it is down, nothing is asked.

Every refusal an upstream sends (429, quota messages, per-IP blocks, WHOIS rate-limit replies, crt.sh's full connection pooler, connection failures) is stored in the cache database with the time, source, host, interface, public IP, the message and when that IP may ask again. That time is the one the source states (`Retry-After`, `X-RateLimit-Reset`, a JSON field, or text such as "try again in 15 minutes"), else the source's `rate_limit_cooldown`, else `outbound.default_cooldown`. The `availability` table holds, per host and public IP, when the host is expected to accept requests again; sourcecache reads it at start and does not send to a host from an IP before that time. A request tries at most `outbound.max_tries` interfaces (10) after refusals; a host that refuses every interface tried rests on all of them for `outbound.host_backoff` (30 min), doubling while it keeps refusing (up to `host_backoff_max`, 1 day). A browser check (Vercel's and Cloudflare's "verifying your browser" pages) turns programs away whatever their address, so it is not tried from other interfaces: the host rests at once. `sourcecache limits` shows both, in local time. When a host refuses every interface tried, it rests on all of them: for the time it stated each time, else `outbound.host_backoff` (30 minutes), doubling while it keeps refusing.

## What sources seem to do

Few sources state their limits, so sourcecache counts how every upstream request ended, per host, public IP and 10-minute slot, and estimates the rest. `sourcecache limits` (and `learned` in `/stats`) gives each host a verdict and a confidence:

| Verdict | Seen as |
|---|---|
| Rate limit per IP | Refusals after a number of answers while other IPs still get answers; the estimated limit is the median count, and only quotas counted from their start are used |
| Block | Every IP refused, none ever answered (or a limit all our IPs share) |
| Outage | At least 3 failures (5xx, no connection, no answer) and no answer in the last 3 hours |
| Offline | Every page redirects to the home page |
| Overloaded | Often out of connections (crt.sh's database) |
| Flaky | 1% or more of requests fail |
| No limit seen | Answers, with the most one IP got in a day |

These are estimates and do not steer requests. A daily quota's start is `rate_limit_reset_utc` where set, else a day before the refusal.

## The web port: company web pages

`listen.web` (e.g. `127.0.0.1:3129`) opens a second proxy port that fetches and caches **any** site's pages, for the tools that read the web pages of the domains they check: domainfinder (home pages and their redirects), structurefinder (company websites), mailchecker (MTA-STS policies, BIMI logos and certificates) and dnschecker (subdomain-takeover checks). The proxy port stays sources-only. hypermass's active traffic never comes here: it has its own active-proxy-egress.

- Requests go out over the same outbound interfaces, tracked per site and public IP like the sources' (sites are left out of what is learned).
- Redirects are not followed: the tool sees each hop, and a redirect to a site's home page is kept as the site's answer.
- The tool's own User-Agent goes through unchanged; sourcecache adds none.
- A page lives `web.ttl` (30 days, as domainfinder keeps them). 429s, 5xx answers and bot checks (Cloudflare, Vercel, Imperva, DataDome, PerimeterX, SiteGround...) are not stored; an expired copy (kept until `cache.keep_for`, 90 days, old; or `web.stale_for` after expiry) stands in for them and for a site that does not answer, marked `STALE`. A bot check is never retried from another address.
- A site that refuses connections is tried from `web.connect_tries` (2) interfaces with a `web.connect_timeout` of 6 s; then the tool gets a 502 marked `X-Source-Cache: ERROR`, so it can tell sourcecache's error from the site's own 502. Pages over `web.max_body` (8 MiB) get a 502 too.

## crt.sh: database first, web API as fallback

crt.sh's web front end often fails valid searches (HTML 404/502 pages, timeouts on organisation searches). sourcecache answers the searches it can reproduce exactly from crt.sh's public PostgreSQL database instead, with the SQL crt.sh itself runs and the web API's exact JSON: `?q=<domain>&output=json` and `?O=<organisation>&output=json` (optionally with `exclude=expired`, `deduplicate=Y`), and certificate downloads `?d=<id>`. Everything else, and any request the database cannot answer, goes to the web API. Answers are cached under the same keys either way. Database connections leave through the outbound interfaces. `crtsh_database: false` on the `crtsh` source turns this off.

**Row limit (`&limit=<n>`, at most 100,000).** The web API stops every search at 10,000 rows; domainfinder's own database searches use 50,000. A search with sourcecache's `limit` parameter runs on the database with that limit (and up to 300 s). When the answer reaches the limit (a search past it returns an arbitrary part each time), the rows an earlier cut-off answer saw are kept too (with `exclude=expired`, only those still valid), as domainfinder does. When the database cannot answer, the web API's answer is given without `limit`, marked `X-Crtsh-Route: web` and never stored under that search; an earlier database answer (kept until `cache.keep_for` old) stands in instead when there is one, with the certificates the web API adds (`X-Crtsh-Route: database (earlier answer) + web`).

**Windows (`&not_after_from=` / `&not_after_to=` with dates `YYYY-MM-DD`, `&id_from=` / `&id_to=` with crt.sh certificate IDs; from inclusive, to exclusive).** A search too big for any row limit can be split by the tool into windows that each fit, then merged. The window is added to the database search; a windowed search is answered like one with its own row limit (database only, `&limit` else 10,000). When the database cannot answer, the web API's rows are filtered to the window, marked `X-Crtsh-Route: web (filtered to the window)` and not stored. When crt.sh cut the web API's answer off (about 10,000 rows for the whole search), the window's rows are only a part too: `X-Crtsh-Limit` then gives the number of rows that are there, 0 included, so a client that compares its count with the limit sees a cut-off answer.

## Seeding from domainfinder's cache

`sourcecache import-domainfinder ~/domainfinder/domainfinder-cache.sqlite` copies domainfinder's cached HTTP answers into sourcecache's cache, so the first runs of every tool start warm. It applies the same rules as a live fetch and keeps each answer's original fetch time, so nothing lives longer than it would have. `--dry-run` shows what would be imported. Run it again at any time: answers older than what the cache holds are skipped. Answers that expired within `stale_for` are imported too, to stand in when a fresh lookup fails. With `listen.web` set it also brings over domainfinder's web pages (each redirect hop and the final page), and it always brings its crt.sh database searches (as the same search with `&limit=`). domainfinder's WHOIS answers are left out: one of its paths keeps only the first read of a reply.

## Admin endpoint

| Request | Result |
|---|---|
| `GET /healthz` | `ok` (never needs the token) |
| `GET /stats` | Per source: requests, hits, misses, shared, bypassed, upstream requests, `upstream_saved`, stored entries and bytes, reasons answers weren't stored. Per interface: requests, 429s, errors. Hosts currently resting on an interface. |
| `GET /dashboard` | A page with gauges, graphs and tables of all this, for a browser (`/` leads there) |
| `GET /dashboard.json` | The figures behind it, cheap enough to ask every few seconds |
| `GET /dashboard/detail.json?card=N&row=NAME` | The details behind one row of a card (see below) |
| `GET`, `POST /dashboard/action.json?card=N&row=NAME&action=NAME` | How a button of a row is going; press it (see below) |
| `GET /logs` | A page with the event log: filters, search, 50 to 1,000 entries per page |
| `GET /logs.json?program=&level=&text=&since=&until=&limit=&offset=` | The events behind it, newest first (`level`: `warning`, `error` or `sessions`; times ISO 8601) |
| `GET /ca.pem` | The CA certificate |
| `POST /purge?source=…` / `host=…` / `key=<hex>` / `all=1` | Delete cached answers |
| `POST /prune` | Delete expired answers now |

`GET /discover` needs no token: the proxy, web and DNS addresses, the CA certificate (`ca_pem`) and the refresh header and DNS option. Tools ask it at start-up to use sourcecache with no settings of their own.

With `admin.token` set, send `Authorization: Bearer <token>`. The dashboard page itself comes without it (it holds no figures) and asks for the token.

**A card of your own on the dashboard.** `admin.panels` lists JSON files that other programs write (relative to the configuration file, at most 256 KB each). They are read whenever the page asks; a missing or broken file says so on its card. Replace the file in one step (write a new one, then rename it).

```json
{"title": "Jobs", "updated": 1767100000, "note": "a line of text", "facts": [["Running", "3"]],
 "columns": ["Name", "Done"], "rows": [["first", 12], ["second", 7]]}
```

**Fixed column widths.** Without more, columns fit their contents and move when these change. Write every column as `"Name|20"` to keep them still: the number is its share of the width, `"Done|>8"` also sets it to the right. A text too long for its column ends in "…" and is shown in full when you point at it. Tables in the details of a row take the same widths; there, a text too long goes on in the next line.

**Details of a row.** Add `"details": ["first", "second"]` to the card, one name per row (letters, digits, `.`, `_`, `-`). A click on a row then opens a panel beside the page, filled from `<card>.d/first.json` next to the card's file (at most 1 MB). Each entry of `parts` is one box; `wide` gives it the full width.

```json
{"title": "First job", "note": "running", "updated": 1767100000,
 "history": {"rows": [[1767099880, 5, 2], [1767099940, 7, null]]},
 "parts": [
  {"wide": true, "numbers": [["Done", 12]]},
  {"title": "Speed", "unit": "number", "series": [["Done per minute", 1], ["Failed", 2]]},
  {"title": "About", "facts": [["Started", "9:14 AM"]]},
  {"title": "By type", "parts": ["Done", "Left"], "bars": [["Pages", 10, 3]]},
  {"title": "Messages", "columns": ["Time", "Text"], "rows": [["9:15 AM", "ready"]]},
  {"title": "Inputs", "list": ["a", "b"]}]}
```

A graph takes one or two columns of `history.rows`, whose first column is the time in seconds (one row a minute; `null` leaves a gap). `unit` is `number`, `bytes`, `bytes/s` or `percent`.

**Fresh figures while a panel is open.** The page asks for the open row's file every 3 seconds. A program that wants to write it more often only while somebody looks can set the file's access time to 0 when writing it: each reading by the page sets it again (on file systems mounted with `relatime` or `strictatime`).

**Buttons for a row.** Add `"actions": [{"name": "stop", "label": "Stop", "text": "End this job now?"}]` to a detail file. A click asks for confirmation with `text`, then sourcecache writes `<card>.d/actions/<row>.json`: `{"action": "stop", "state": "asked", "text": "…", "at": …, "updated": …}`. The card's program carries it out and replaces the file with `state` `working`, `done` or `failed` and its own `text`. While one is under way no other is accepted (for at most 15 minutes without an update). A POST from another site's page is refused.

**The event log.** sourcecache notes its starts, stops, warnings and errors in `<database>.events.jsonl` (the same message at most once in 10 minutes). `admin.events` lists files of other programs to show with them. One JSON object per line, times in UTC; the page shows them in the browser's time zone. A program that writes `event` `start` and `finish` gets its sessions under "Starts and finishes".

```json
{"at": "2026-12-30T20:19:19.123Z", "level": "info", "program": "jobs", "event": "start", "text": "Started the first job"}
```

`level` is `info`, `warning` or `error`. Each file's last 20,000 events are searchable; sourcecache sets its own file aside as `.1` at 4 MB, and reads such a file along for the others.

Everything on the admin port is meant for this machine. To open the dashboard from others, set a token before you let `listen.admin` listen on more than 127.0.0.1.

## Commands

| Command | Does |
|---|---|
| `sourcecache serve [--no-ip-check]` | Run the cache |
| `sourcecache init-ca` | Create the private CA (once; never overwrites) |
| `sourcecache trust-bundle -o FILE` | Write the system CAs plus the sourcecache CA |
| `sourcecache env --bundle FILE` | Print the proxy and certificate settings for the tools |
| `sourcecache check-interfaces` | Show each interface's public IP and any problems |
| `sourcecache sources` | List the cached sources, TTLs, limits and WHOIS listeners |
| `sourcecache stats [--json]` | What the cache holds, per source (works while `serve` runs) |
| `sourcecache prune` / `purge --source S \| --host H \| --all` | Maintenance from the command line |

## Security

The CA key can impersonate any host to a tool that trusts the bundle. Keep `ca/` readable only by the sourcecache user (`init-ca` creates the key with mode 0600). Give the bundle only to the tools' hosts. Per-host certificates last 7 days and exist only in memory. Credentials never reach the cache: a paid source's key is left out of what is stored, and other requests that carry credentials are forwarded without being stored.

## Tests

```bash
source start-venv.sh
pytest
```

The end-to-end tests run sourcecache against fake upstream servers, using 127.0.0.1, 127.0.0.2 and 127.0.0.3 as three outbound interfaces. They need no network access.

`pytest --live` also runs `tests/live` against the real sources, using the cache database from `./sourcecache.yaml` (default `./sourcecache.sqlite`), so answers persist between runs and expire on their own TTLs; tests that need a fresh fetch clear only their own entries, and `SOURCECACHE_TEST_FRESH=1` gives a run an empty cache of its own. (about a minute; needs network access). It checks MISS then HIT for each source, RDAP redirects, that uncached hosts keep their real certificate, the TTL floor, User-Agent replacement and `/stats`. If `~/dnschecker/.venv/bin/dnschecker` exists (or `$SOURCECACHE_TEST_DNSCHECKER` names one), it also runs dnschecker through the proxy and directly and compares the results. mailchecker is compared the same way. `SOURCECACHE_TEST_DOMAINFINDER=1` adds domainfinder (slow), `SOURCECACHE_TEST_LARGE=1` the IRS 990 index and PUDL downloads (about 340 MB), and `SOURCECACHE_TEST_TOOLS=0` turns the tool comparisons off. SEC and Wikidata need a User-Agent: `$SOURCECACHE_TEST_USER_AGENT`, or the `sec` source's `user_agent` in `./sourcecache.yaml`; without one those tests are skipped.

## Documentation

| File | Contents |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | Changes per version |
| [SOURCES.md](SOURCES.md) | Which sources each tool uses, which are cached and why |
| [HANDOFF.md](HANDOFF.md) | Decisions, design, open questions and next steps for whoever continues |
| [sourcecache.example.yaml](sourcecache.example.yaml) | Annotated configuration |
