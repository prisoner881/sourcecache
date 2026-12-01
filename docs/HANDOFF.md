# Shared Source Cache — Handoff

As of 1 Dec 2026

## Purpose and status

The project is a shared, persistent cache that sits in front of the rate-limited public sources used by three or more of five in-house tools, with no changes to the tools' code. The design is agreed in outline. Nothing has been built. The repository `prisoner881/sourcecache` holds only this documentation so far, in `docs/`.

**Goal.** Reduce load on free public sources (crt.sh, RDAP, WHOIS, GLEIF) by answering repeat queries from a cache with sensible TTLs, and absorb bursts by spreading cache misses across several outbound IPs.

**Decisions made so far**

- Scope: cache only sources used by **three or more** tools: crt.sh, RDAP domain lookups, RDAP IP/network lookups, port-43 WHOIS, GLEIF, and the IANA RDAP bootstrap files.
- The tools must not need code changes. They are redirected through proxy settings, trusted-certificate settings and hostname overrides.
- Two components: an **edge** beside each tool that intercepts requests, and a **core** on a multi-VLAN server that holds the cache and makes every upstream call.
- Storage: a separate `sourcecache` database on the existing PostgreSQL 17 server behind pgBouncer.
- Several public IPs, one per VLAN, are used **for bursts only**. A primary IP carries normal traffic, and extra IPs join only when a backlog builds. The owner's stated intent is to lower load on these free sources through caching.

**Not yet decided:** where the core server lives, how many IPs and from which networks, where the Python tools run, and the implementation language (see [Open questions](#open-questions)).

## Repositories examined

Five repositories were analysed, all owned by `prisoner881` on GitHub. The analysis is read-only; no changes were made to any of them.

| Repository | Language | Branch analysed | What it does |
| --- | --- | --- | --- |
| [structurefinder](https://github.com/prisoner881/structurefinder) | Python (`requests`) | default | Maps an organisation's legal structure (parents, subsidiaries) from registries, SEC, GLEIF, Wikidata; reads domainfinder output |
| [domainfinder](https://github.com/prisoner881/domainfinder) | Python (`httpx`) | default | Finds domains an organisation owns (crt.sh, RDAP, WHOIS, GLEIF, SEC, Wikidata, reverse DNS) |
| [dnschecker](https://github.com/prisoner881/dnschecker) | Python (`httpx`) | default | DNS health and security checks; RDAP/WHOIS registration data; CT hostnames |
| [mailchecker](https://github.com/prisoner881/mailchecker) | Python (`httpx`) | default | Mail security checks (SPF, DKIM, DMARC, MTA-STS, BIMI, blocklists); RDAP/WHOIS; crt.sh for DKIM selectors |
| [hypermass](https://github.com/prisoner881/hypermass) | Go | `hypermass-1.2` at `66c8002` | Fork of OWASP Amass v5 for external attack-surface enumeration; production runs 30–50 engines on AWS EKS against shared PostgreSQL 17 |

The owner asked for `hypermass-1.2`. Its source plugins are identical to `hypermass-1.1` (`f4e002e`); the two differ only in port-sweep and write-guard code. dnschecker and mailchecker share near-identical `rdap.py` and `whois.py` modules.

## Shared-source inventory

Six sources are used by three or more tools and are in scope; four more are shared by exactly two tools and are out of scope for now.

| Source | structurefinder | domainfinder | dnschecker | mailchecker | hypermass | Tools | In scope |
| --- | --- | --- | --- | --- | --- | --- | --- |
| RDAP domain lookups | ✔ | ✔ | ✔ | ✔ | ✔ | 5 | Yes |
| crt.sh |  | ✔ | ✔ | ✔ | ✔ | 4 | Yes |
| Port-43 WHOIS |  | ✔ | ✔ | ✔ | ✔ | 4 | Yes |
| RDAP IP / network lookups |  | ✔ |  | ✔ | ✔ | 3 | Yes |
| GLEIF API | ✔ | ✔ |  |  | ✔ | 3 | Yes |
| IANA RDAP bootstrap files | ✔ | ✔ |  |  | ✔ | 3 | Yes |
| certspotter |  |  | ✔ |  | ✔ | 2 | No |
| subdomain.center |  |  | ✔ |  | ✔ | 2 | No |
| SEC EDGAR | ✔ | ✔ |  |  |  | 2 | No |
| Wikidata SPARQL | ✔ | ✔ |  |  |  | 2 | No |

All six in-scope sources are keyless, so cached answers can be shared across tools without leaking credentials. certspotter and subdomain.center are tightly rate-limited and would be cheap to add later as configuration.

**Same provider, different queries (shared rate limits, no shared data):** HackerTarget (hypermass `hostsearch`; domainfinder `findshareddns`, `reverseiplookup`) and SecurityTrails (hypermass `/v1/domain/{name}/subdomains`; domainfinder `/v1/domains/list`, `/associated`).

**Excluded:** DNS resolution (dnschecker and mailchecker need live answers, and DNS has its own TTLs), website fetches, and every source used by only one tool.

## Where each tool calls the in-scope sources

The tools ask crt.sh four different questions, so only one crt.sh request is shared exactly; RDAP domain requests and GLEIF `lei-records/{LEI}` match exactly across tools. Paths are relative to each repository.

| Source | Tool | Location | Request as sent |
| --- | --- | --- | --- |
| crt.sh | dnschecker | `src/dnschecker/checks/hostnames.py:55` | `?q=%.{domain}&output=json&exclude=expired`, 3 attempts, 60 s timeout |
| crt.sh | domainfinder | `src/domainfinder/sources/crtsh.py:144,172,210`; `pipeline.py:418` | `O={org}`; `q={seed}` and `q=%.{seed}` with `exclude=expired`. Tries crt.sh's PostgreSQL database first (`sources/crtsh_db.py`) |
| crt.sh | mailchecker | `src/mailchecker/checks/dkim.py:268` | `?q=%._domainkey.{domain}&output=json` (expired certificates included), 20 s timeout |
| crt.sh | hypermass | `engine/plugins/api/crtsh.go:122` | `?CN={name}&output=json&exclude=expired` (common-name search), 30 s timeout |
| RDAP domain | dnschecker | `src/dnschecker/rdap.py:9`; called at `checks/domain.py:83`, `lookups.py:71` | `rdap.org/domain/{name}`, redirects followed |
| RDAP domain | mailchecker | `src/mailchecker/rdap.py:9`; called at `checks/domain.py:63` | `rdap.org/domain/{name}`, redirects followed |
| RDAP domain | domainfinder | `src/domainfinder/collectors/rdap.py:20-25,330` | Registry from IANA bootstrap, `rdap.org` fallback; cached 3 days |
| RDAP domain | structurefinder | `src/structurefinder/sources/rdap.py:24` | Registry from IANA bootstrap; registrant and contacts |
| RDAP domain | hypermass | `engine/plugins/whois/rdap.go:60,154` | Registry from IANA bootstrap; falls back to WHOIS (`whois/fqdn_lookup.go:109`) |
| RDAP IP | mailchecker | `src/mailchecker/rdap.py:76`; called at `checks/mx.py:152` | `rdap.org/ip/{ip}` for MX host addresses |
| RDAP IP | domainfinder | `src/domainfinder/collectors/rdap.py:508`; called at `fingerprint.py:53` | Registry from IANA ipv4/ipv6 bootstrap |
| RDAP IP / AS / entity | hypermass | `engine/plugins/api/rdap/ipaddr.go:86`, `netblock.go:128`, `autsys.go:98` | openrdap library; bootstrap files cached in `.openrdap/`, answers not cached |
| WHOIS | dnschecker | `src/dnschecker/whois.py` | `whois.iana.org` referral, then the registry; port set in `config.py:61` |
| WHOIS | mailchecker | `src/mailchecker/whois.py` | Same as dnschecker (near-identical module) |
| WHOIS | domainfinder | `src/domainfinder/collectors/whois.py:86,137` | Cached, one query at a time per server, one second apart |
| WHOIS | hypermass | `engine/plugins/whois/fqdn_lookup.go:224` | `likexian/whois` library |
| GLEIF | structurefinder | `src/structurefinder/sources/gleif.py:16,130-175` | `lei-records/{lei}`; `filter[entity.legalName]`, `filter[entity.names]`, `filter[fulltext]`, `filter[entity.registeredAs]`; `{level}-parent-relationship`, `-parent-reporting-exception` |
| GLEIF | domainfinder | `src/domainfinder/collectors/gleif.py:132,156,162` | `filter[entity.legalName]`; `lei-records/{lei}/{rel}`; `ultimate-children` |
| GLEIF | hypermass | `engine/plugins/api/gleif/gleif.go` | `fuzzycompletions?field=entity.legalName`; `lei-records/{id}`, `/direct-parent`, `/direct-children` |
| IANA bootstrap | structurefinder, domainfinder, hypermass | `sources/rdap.py:24`; `collectors/rdap.py:20-22`; `whois/rdap.go:60` | `data.iana.org/rdap/dns.json` (domainfinder also ipv4/ipv6) |

dnschecker defines `ip_owner()` (`rdap.py:71`) but never calls it; it finds network owners through Team Cymru DNS (`lookups.py:90`). domainfinder's crt.sh database route (PostgreSQL, port 5432) is used only by domainfinder and is not intercepted.

## Existing caching in each tool

Only domainfinder has a durable cache worth reusing as a model; the existing caches stay in place in front of the new one.

| Tool | What it caches | Where | Lifetime |
| --- | --- | --- | --- |
| domainfinder | Raw HTTP answers and WHOIS replies, with fallback to expired answers when a fresh lookup fails | SQLite file (`src/domainfinder/cache.py`), WAL mode, shared by concurrent runs | Per read: crt.sh and RDAP 3 days, bootstrap 7 days; expired answers kept 30 days |
| structurefinder | HTTP answers | Cache directory (`config.py:12,29`; `--cache-dir`, `--no-cache`) | 24 hours by default (`--cache-ttl`) |
| dnschecker | Per-run results only (ASN lookups, registration status) | Memory (`context.py:27,30`) | One run |
| mailchecker | Per-run results only (e.g. crt.sh DKIM selectors) | Memory | One run |
| hypermass | Derived assets, not raw answers; an asset is skipped if a source checked it within its TTL (`support.AssetMonitoredWithinTTL`) | Shared PostgreSQL graph database | Per source in `resources/config.yaml`, 1 to 30 days |

Hypermass's graph database cannot serve other tools because it stores derived assets. The new cache sits underneath it and also helps when a TTL expires or an engine starts with nothing stored.

## Architecture

Only the core contacts the in-scope sources; a thin edge beside each tool intercepts those hostnames and forwards the requests to it.

![Cache architecture: edges, core, burst IPs](architecture.png)

Everything the cache does not cover leaves directly from where the tool runs, so probes and target traffic never use the cache's IPs. Because all upstream calls happen in one core process, request merging and rate-limit state need no cross-process coordination.

## Routing the tools without code changes

Every tool's HTTP client already honours proxy and trusted-certificate settings, so HTTPS sources can be redirected by configuration alone; WHOIS needs a hostname override.

| Tool | HTTP client | Honours proxy settings | Trusts an added certificate authority via |
| --- | --- | --- | --- |
| domainfinder | httpx with `trust_env=True` (`http.py:143`) | Yes | `SSL_CERT_FILE` |
| dnschecker | httpx (proxy settings on by default); `ssl.create_default_context()` (`http.py:12`) | Yes | `SSL_CERT_FILE` |
| mailchecker | Same as dnschecker | Yes | `SSL_CERT_FILE` |
| structurefinder | `requests.Session` (`httpclient.py:102`) | Yes | `REQUESTS_CA_BUNDLE` (requests ignores `SSL_CERT_FILE`) |
| hypermass | Every transport uses `http.ProxyFromEnvironment` (`internal/net/http/http.go:85`; `engine/sessions/http_clients.go:99,118,134`; `engine/plugins/api/rdap/plugin.go:83`) | Yes | `SSL_CERT_FILE` |

**Mode A: proxy setting (the four Python tools).** Set `HTTPS_PROXY=http://127.0.0.1:3128` to point at the local edge, and point the certificate variable at a bundle of the system authorities plus the cache's private certificate authority. The edge decrypts only allowlisted hosts. Every other connection is tunnelled untouched, so target certificates seen by dnschecker and mailchecker stay real.

**Mode B: sidecar with hostname overrides (Hypermass on EKS).** Do not set the proxy variables for Hypermass. Its General, Probe and Crawl clients all follow them, so service-detection probes would pass through the proxy. Refused connections and timeouts would then come back as proxy 502 errors and distort classification. Instead:

- Run the edge as a sidecar in each engine pod.
- Use `hostAliases` to point only the cached hostnames at the sidecar, each at its own loopback address (for example `crt.sh` → `127.10.0.1`, `rdap.verisign.com` → `127.10.0.2`).
- The sidecar listens on ports 443 and 43 on those addresses and identifies the intended host from the address it was called on.
- Generate the hostname list from the IANA bootstrap files plus `rdap.org`, `crt.sh`, `api.gleif.org`, `data.iana.org` and the registry WHOIS servers.

**WHOIS.** Raw port-43 connections ignore proxy settings in both Python and Go. Mode B's per-host loopback address solves this. For Python tools run outside containers, the same `/etc/hosts` entries work but need root; the alternative is running them in a container. WHOIS servers missing from the list (mostly registrar-level referrals) connect directly and are not cached.

## Cache behaviour

The cache serves exact-match GET answers with a TTL per source, falls back to expired copies when a source fails, and keeps negative RDAP answers fresh for only 1 hour.

**Cache key.** Only GET requests are cached. The key is the SHA-256 of the normalised URL: lower-case host, default port dropped, query parameters sorted, headers ignored. Sorting makes domainfinder's `?q=…&exclude=expired&output=json` match dnschecker's `?q=…&output=json&exclude=expired`. WHOIS keys are `whois://{server}/{query}`.

**What is stored.** Only valid answers, checked per source:

- crt.sh must return a JSON array; it sometimes answers 200 with an HTML error page.
- RDAP must return a valid record of the expected object class.
- GLEIF must return JSON.
- Redirects (`rdap.org` to a registry) and genuine 404s are stored.
- 429s, 5xx errors, timeouts and WHOIS rate-limit texts are never stored.

| Answer | Fresh for | Expired copy kept for | Reason |
| --- | --- | --- | --- |
| crt.sh | 3 days | 30 days | domainfinder already uses 3 days |
| RDAP domain, found | 1 day | 30 days | dnschecker and mailchecker report expiry and status |
| RDAP domain 404, WHOIS "no match" | 1 hour | None | dnschecker flags unregistered domains as a takeover risk |
| RDAP IP / network | 7 days | 30 days | Allocations change rarely |
| `rdap.org` redirects, IANA bootstrap files | 7 days | 30 days | Matches domainfinder |
| WHOIS record | 1 day | 30 days | Same freshness as RDAP |
| GLEIF | 1 day | 30 days | GLEIF updates daily |

Domain and IP RDAP answers are told apart by URL path (`/domain/` versus `/ip/`, `/autnum/`, `/entity/`).

**Expired copies as fallback.** When an upstream fails or is backing off, the last expired copy is served. The tools cannot tell, so an `X-Source-Cache: STALE; age=…` header and the metrics record it.

**Merging duplicate requests.** When several identical requests arrive together, one goes upstream and the rest wait for its answer. All upstream calls now happen in the core, so this is done in memory.

**Finishing slow fetches.** If a tool gives up (mailchecker waits only 20 s for crt.sh), the core completes the fetch and stores the answer, so the tool's next attempt is a cache hit. This is the largest single gain for crt.sh.

**Admin endpoint.** Purge by key, source or host; report hits, misses and expired-copy serves per source.

## Database schema

One table holds every cached answer; rate-limit and backoff state lives in the core's memory, so no coordination tables are needed.

```sql
CREATE TABLE cache_entry (
  key          bytea PRIMARY KEY,        -- sha256 of the normalised request
  source       text NOT NULL,            -- crtsh | rdap_domain | rdap_ip | whois | gleif | bootstrap
  request      text NOT NULL,            -- normalised URL or whois://server/query
  status       smallint NOT NULL,
  headers      jsonb,
  body         bytea,                    -- zstd-compressed (crt.sh answers can be tens of MB)
  fetched_at   timestamptz NOT NULL,
  fresh_until  timestamptz NOT NULL,
  stale_until  timestamptz NOT NULL,
  hits         bigint NOT NULL DEFAULT 0 -- updated in batches, not on every hit
);
CREATE INDEX ON cache_entry (stale_until);   -- an hourly job deletes rows past stale_until
```

An earlier draft had an `upstream_backoff` table and PostgreSQL advisory locks for coordinating many sidecars. Both were dropped when all upstream calls moved into a single core process. They return only if the core is ever run as several active replicas.

## Multiple outbound IPs for bursts

The core has one network interface per VLAN, each with its own public IP; a primary IP carries normal traffic and the others join only while a backlog builds.

**Sending traffic out a chosen interface.** Each VLAN interface gets its own routing table, selected by source address. Without this, Linux sends everything via the main default gateway whatever the source address:

```bash
ip route add default via 10.20.1.1 dev vlan201 table 201
ip rule add from 10.20.1.10 table 201
```

In Go, use one `http.Transport` per outbound address, each with `net.Dialer{LocalAddr: &net.TCPAddr{IP: <vlan addr>}}`; the WHOIS dialer binds the same way. DNS lookups for source hostnames are not rate-limited and can use one interface.

**Startup check.** Fetch the public IP through each interface from an echo service such as `checkip.amazonaws.com`. Refuse any interface whose public IP differs from its configured value or duplicates another. This catches a firewall that maps every VLAN to the same public address, which would silently defeat the scheme.

**Limits per source host and per IP.** Track concurrent requests, the minimum gap between requests, an adaptive rate (rises slowly on success, halves on a 429) and any `Retry-After` time. Start from the tools' own politeness settings, for example domainfinder's `rdap.org` limit of 2 concurrent requests 0.5 s apart (`src/domainfinder/http.py:26-34`).

**Burst spillover rules**

1. The primary IP carries all traffic at the normal limits.
2. An extra IP joins for a host only when that host's queue waits longer than a threshold (for example 10 s) while the primary is at its limit or rate-limited.
3. IPs are added one at a time, each at the same limits, up to a per-source cap.
4. Extra IPs retire once the queue has been empty for a while (for example 2 minutes), so they do not flap.
5. A 429 or WHOIS rate-limit text blocks only that IP for that host; the request retries at once on another active IP, at most once per IP.
6. 5xx errors and timeouts mean the source itself is struggling. They slow the host on every IP and never trigger spillover.
7. When every allowed IP is blocked for a host, serve the expired copy if there is one, otherwise a 503 with the shortest `Retry-After`.

RDAP limits follow the server that actually answered, since `rdap.org` and each registry limit separately. WHOIS servers report limits as text (for example "limit exceeded"), so the core needs per-server patterns that treat those replies as a 429.

**Metrics that show the intent.** Per source, report requests from tools against requests sent upstream (load saved by caching), and the share of time spent spilled over. A source that is spilled over constantly has limits set too low; it is not having bursts.

## Risks, limits and known issues

The main limit is that only identical requests are reused, which caps cross-tool hits for crt.sh; the main operational risk is the private certificate authority.

| Item | Effect | Handling |
| --- | --- | --- |
| Exact-match reuse only | The tools send crt.sh four different queries (`q=%.d`, `q=d`, `CN=d`, `q=%._domainkey.d`), so crt.sh cross-tool hits come mostly from repeat runs and the 30–50 Hypermass engines sharing one cache | Accept for now. Aligning queries needs tool changes. Deriving narrow answers from broad ones is rejected: crt.sh caps results at 10,000 rows, so a derived answer could be silently incomplete |
| Private certificate authority | Anyone holding its key could impersonate the allowlisted hosts to the tools | Key stays on the core, which issues edges short-lived certificates for allowlisted hosts only; decrypt only those public-data hosts; distribute the trust bundle deliberately |
| Hypermass RDAP skips certificate checks | `engine/plugins/api/rdap/plugin.go:81` sets `InsecureSkipVerify: true` | Existing issue, unrelated to this project; worth fixing separately |
| GLEIF parent endpoint names differ | `direct-parent` (hypermass) versus `direct-parent-relationship` (structurefinder) may not match exactly | Confirm the exact paths during testing |
| Proxy errors if an edge is down | Python tools in Mode A get connection errors | Run the workstation edge as a supervised service; edge falls back to direct fetches when the core is unreachable (configurable) |
| Sources grouping IPs | Many sources group addresses by /24 or provider network (ASN), shrinking the burst multiplier and risking a range-wide block | Prefer IPs from different networks; per-source `spread` switch and caps; cache IPs carry no other traffic |
| Existing caches remain | domainfinder's 3-day and structurefinder's 24-hour caches sit in front of the new one | Harmless; shorten their TTLs later if needed |
| Certificate checks through the proxy | dnschecker and mailchecker inspect target certificates; tunnelled traffic should preserve them | Verify in phase 1 testing |

## Work plan

Four phases, each testable on its own; the core and Mode A come first because they need no Hypermass changes or EKS work.

1. **Core and HTTPS caching.** Build the core with the HTTPS path (crt.sh, RDAP, GLEIF, bootstrap files), the `cache_entry` table, URL normalisation, per-source validation and the TTL configuration. Build the Mode A edge. Test with domainfinder and dnschecker, including that dnschecker's and mailchecker's target certificate checks still see real certificates.
2. **Upstream control.** Add request merging, finishing fetches after a tool gives up, the outbound interface pool, the startup public-IP check and the burst spillover scheduler.
3. **Sidecar and WHOIS.** Build the Mode B edge (loopback addresses from `hostAliases`), the WHOIS listener and per-server rate-limit text patterns. Deploy as a sidecar on one Hypermass engine in EKS before rolling out to all 30–50.
4. **Operations.** Add metrics (load saved, spillover time, expired-copy serves) and the admin endpoint, then tune TTLs and limits against real hit rates.

Suggested implementation: one Go binary with `elazarl/goproxy` for selective decryption and `pgx` for PostgreSQL, the same binary running as core or edge. Not yet confirmed by the owner.

## Open questions

The first four answers decide the deployment; nothing should be built past phase 1 without them.

- [ ] Where will the multi-VLAN core server live: on premises, or in AWS (several network interfaces, each with an Elastic IP)? If on premises, Hypermass edges in EKS reach it over a VPN or Direct Connect.
- [ ] How many public IPs are available, and are they in the same /24 or from the same provider?
- [ ] Where do the four Python tools run: workstations, CI, or containers? This decides whether WHOIS interception needs root on the host.
- [ ] Is a new Go service acceptable? The alternative is a Python add-on for mitmproxy: quicker to prototype, heavier to run in 30–50 pods.
- [ ] Starting values for the spillover threshold (suggested 10 s), retire delay (suggested 2 minutes) and per-source IP caps.
- [ ] Should an edge fetch directly from the source when the core is unreachable, or return an error?

## Appendix: reproducing the analysis

The analysis can be repeated from shallow clones of the five public repositories; no credentials are needed to read them.

```bash
for r in structurefinder domainfinder dnschecker mailchecker; do git clone --depth 1 https://github.com/prisoner881/$r; done
```

```bash
git clone --depth 1 --branch hypermass-1.2 https://github.com/prisoner881/hypermass
```

```bash
grep -rnE "crt\.sh|rdap\.org|data\.iana\.org/rdap|api\.gleif|whois\.iana|certspotter|subdomain\.center" --include=*.py --include=*.go .
```

**Session notes for whoever continues**

- The other `prisoner881/hypermass` branches (`chore/*`, `docs/briefing-rework`, `fix/*`) were not examined. `service-detection` is frozen per Hypermass's own briefing (`docs/HYPERMASS_BRIEFING.md`) and must not be touched.
- The owner uploaded a dnschecker archive during the session and then asked for it to be disregarded; it was not opened.
- Line numbers in this document were taken on 30 Nov 2026 from the default branches (and `hypermass-1.2` at `66c8002`); recheck them before editing code.
- A live, editable copy of this document exists as a Claude Doc; this Markdown file is the copy kept with the code.
