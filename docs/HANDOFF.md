# sourcecache — Handoff

As of 16 Dec 2026, version 0.15.11.

## Purpose and status

sourcecache is a shared cache in front of the rate-limited public sources used by five in-house tools. It spreads its upstream requests across a list of outbound network interfaces, and the tools need no code changes.

**Status (14 Dec 2026).** It runs against the live sources on the owner's PC, over 47 VLAN interfaces with a public IP each. A live test suite runs about every 12 minutes there. dnschecker, mailchecker and domainfinder gave the same verdicts through it as directly. Not done yet: no tool uses it in daily work, no server has run for more than minutes at a time, hypermass has not been tried, and the WHOIS and DNS listeners need ports 43 and 53, which Linux reserves for root.

## Requirements from the owner

These supersede the preliminary design of 1 Dec 2026 wherever the two differ.

| Requirement | Effect on the design |
|---|---|
| Cache **every source that needs no API key**, not only sources shared by three or more tools | 28 HTTP sources plus WHOIS ([SOURCES.md](SOURCES.md)); keyed requests are never cached |
| **Load-balance** across a user-specified list of interfaces and sub-interfaces | Replaces the earlier design, where a primary IP carried normal traffic and extra IPs joined only during bursts. Every interface now carries traffic. |
| Keep answers for **30 days or the data's TTL, whichever is shorter** | Lifetime = min(source TTL, the answer's own TTL, 30 days) |
| **Never serve an answer after it expires**, and prune expired data | Replaces the earlier plan to serve expired copies when a source fails. `get` filters on `expires_at`, and a pruner deletes expired rows every 10 minutes. |
| **Python**, with versions available on Ubuntu 26.04 LTS; pip modules allowed; venv set up like the other tools | Replaces the earlier plan for a Go binary. `requires-python >=3.12`; `start-venv.sh` copied from domainfinder |
| **SQLite for now**; PostgreSQL 17 likely in production | Storage sits behind a `Store` interface; the schema maps directly to PostgreSQL |
| Versioning starts at 0.0.1: fixes and minor changes raise the patch number, features the minor number; the major number changes only when the owner says so | [CHANGELOG.md](CHANGELOG.md) is kept up to date with every change |
| Push finished code to the repo once it passes testing; always update the documentation | — |

## Design

sourcecache is one process. The listeners feed a cache service, which calls an outbound pool on a miss:

| Module | Role |
|---|---|
| `proxy.py` | Proxy listener (`HTTPS_PROXY`): decrypts CONNECTs to cached hosts with the private CA and refuses the rest. Also the TLS listener for hostname overrides (certificate from SNI, upstream from Host). |
| `whois.py` | Port-43 listeners, one per WHOIS server. Rate-limit texts count as a 429 and "no match" replies as negative answers. bgp.tools bulk queries are supported. |
| `service.py` | Cache lookup, coalescing of identical in-flight requests, fetches that finish after the tool gives up, the TTL rule, and the pruner. |
| `outbound.py` | One httpx client per interface (`local_address`, optional `SO_BINDTODEVICE`). Least-loaded / least-recently-used choice per upstream host, per-host-per-interface limits, rest after a 429 and failover, connection failover, start-up public IP check. |
| `validate.py`, `ttl.py`, `keys.py` | What may be stored, how long it lives, and the cache key. |
| `store.py` | `Store` interface and `SQLiteStore`: WAL mode, zlib-compressed bodies, batched pruning, hit counts written in batches. |
| `certs.py` | Private CA (`init-ca`), 7-day per-host certificates kept in memory, trust bundle. |
| `admin.py`, `cli.py`, `app.py` | Admin endpoint, command line, wiring. |
| `data/defaults.yaml` | The 28 built-in sources with TTLs, validators and politeness limits. The limits come from the tools' own settings, for example domainfinder's `HOST_LIMITS`. |

**Changes from the 1 Dec design, and why:**

- **One process instead of a separate edge and core.** The Python tools point `HTTPS_PROXY` at sourcecache directly, and hypermass reaches the TLS listener through `hostAliases`. A per-pod sidecar is no longer needed for HTTPS, because SNI names the host, so one TLS listener serves every hostname. The trade-off is in [Open questions](#open-questions).
- **The upstream's own TTL counts.** A shorter `Cache-Control: max-age` or `Expires`, or a DNS record TTL, lowers the lifetime. Since 0.1.0 it cannot lower it below `cache.min_ttl` (default 1d, overridable per source), because CDNs such as SEC's send `max-age=13`. `no-store`/`no-cache` are ignored by default and can be honoured per source.
- **DNS over HTTPS is cached** (POST and GET, wire and JSON formats), respecting record TTLs. The earlier design excluded DNS. Only the DoH fallback the tools use is covered; their direct DNS queries to nameservers still go straight to the network.

## Known limitations

| Item | Effect | Handling |
|---|---|---|
| Exact-match reuse only | The tools ask crt.sh four different questions (`q=%.d`, `q=d`, `CN=d`, `q=%._domainkey.d`), so crt.sh hits come mostly from repeat runs and from many hypermass engines sharing the cache | Aligning the queries needs tool changes |
| Tunnelled traffic leaves from the sourcecache host | With `HTTPS_PROXY`, the Python tools' traffic to targets exits from the sourcecache host's default route, not the tool's own host | Run sourcecache on the tools' host, or wait for an edge mode (open question 1) |
| WHOIS needs an address per server | Each listener stands in for one WHOIS server. Servers without a listener (mostly registrar referrals) are asked directly and aren't cached | A sidecar with loopback addresses (127.10.0.x) per pod suits hypermass |
| bgp.tools isn't interceptable | hypermass resolves `bgp.tools` with its own DNS resolvers | Needs a hypermass change |
| RDAP hosts are matched by `*rdap*` | RDAP servers without "rdap" in the name (other than `pubapi.registry.google`) connect directly | Generating the list from the IANA bootstrap files is a planned feature |
| `login.microsoftonline.com`, `raw.githubusercontent.com`, `s3.us-west-2.amazonaws.com` are decrypted | All traffic to these hosts goes through sourcecache; only the listed paths are cached, the rest is forwarded | Remove the source (`enabled: false`) if that is unwanted |
| Answers are held in memory | One crt.sh answer can be tens of MB; `cache.max_body` (512 MiB) is the cap | Streaming large answers is a possible improvement |
| Private CA | Its key can impersonate any host to the tools | Key mode 0600; hand out the trust bundle deliberately |
| hypermass RDAP skips certificate checks | `engine/plugins/api/rdap/plugin.go:81` sets `InsecureSkipVerify: true` | Existing issue, unrelated; worth fixing separately |

## Open questions

- [ ] **Where does sourcecache run, and where do the tools run?** Target traffic never passes through it, so this only concerns source requests.
- [x] Interfaces: 47 public IPs, all in 70.237.96.0/24. That multiplies limits counted per IP (HackerTarget), not limits or blocks per network.
- [ ] DNS sources: Team Cymru is supported since 0.8.0. mailchecker's blocklists are not: their usage terms have to be checked first.
- [ ] Confirm the starting limits in `defaults.yaml` against real 429 rates.
- [ ] PostgreSQL 17: when to move, and whether through the existing pgBouncer.

## Next steps

The goal (owner, 14 Dec 2026): run all five tools through sourcecache, once it is proven stable and effective and each tool has been verified against it.

1. **Endurance**: one server running for 24 hours on real lookups, with steady memory, no dropped requests, and the same answers domainfinder got directly.
2. **Verify each tool** against a direct run (same verdicts; second run mostly from the cache):

| Tool | Verified | Left to do |
|---|---|---|
| domainfinder | 14 Dec 2026, with the sources-only setting (branch `feature/source-proxy`), 3 seeds, about 310 candidates: same verdicts, except where sourcecache got an answer the direct run did not (Brazil's registry) or the domain's own DNS is inconsistent | Merge the branch; a full-size seed; its own crt.sh database searches stay direct, because they return up to 50,000 names and sourcecache's stop at crt.sh's web limit of 10,000 |
| dnschecker | 15 Dec 2026, branch `feature/source-proxy` (1.1.0): 40 domains, same findings, except where the direct run's own lookups failed (Certificate Transparency, RDAP; through the cache it found 38 hostnames for one domain instead of 11, and an unclaimed Netlify site). The branch also reads TTLs from the zone's own nameservers (caches report time left) | Merge the branch |
| mailchecker | 15 Dec 2026, branch `feature/source-proxy` (1.2.0): 40 domains, same findings, except where direct RDAP lookups were rate limited (HTTP 429) or gave an outdated transfer-lock status; Sender Score answers vary between runs either way | Merge the branch; blocklists' usage terms |
| structurefinder | 15 Dec 2026, branch `feature/source-proxy` (0.22.0): 2 organizations, identical output | Merge the branch |
| hypermass | No | See below |

3. **Switch domainfinder's batch** first, then the others. Started 15 Dec 2026: sourcecache runs as a permanent user service (`sourcecache.service`, its own configuration and CA, the shared cache database), domainfinder's `.env` points at it, and domainfinder's branch `feature/source-proxy` waits for domainfinder's own release procedure.
   Later, only when the owner gives the go-ahead, domainfinder stops keeping its own cache. Its cache on 14 Dec 2026, and what is missing here:

   | In domainfinder's cache | Entries | Here |
   |---|---|---|
   | HTTP answers from sources | 107,380 | Yes, kept as long |
   | DNS answers | 639,570 | Yes, through the DNS listener. Not the questions domainfinder puts to a domain's own or its registry's name servers (31,127 of them) |
   | Web pages of candidate domains | 39,839 | **Never** (owner, 14 Dec 2026): active collection from targets. sourcecache refuses such requests |
   | WHOIS | 17,493 | Yes, through the listeners; kept as long |
   | crt.sh database results | 1,143 | As web API searches, not as database queries |
   | HTTP answers from hosts not listed here | 153 | No (registrars' lookup services) |

   domainfinder also falls back to an expired answer when a fresh lookup fails, and shares registrar cooldowns between runs. Keyed (paid) sources are never cached here.
   **Each Python tool needs a setting that sends only its source requests to sourcecache.** domainfinder has one on branch `feature/source-proxy` (`DOMAINFINDER_SOURCE_PROXY`, `_SOURCE_CA`, `DOMAINFINDER_DNS_SERVER`): it asks sourcecache first and goes direct for hosts that are refused, so no list of sources is needed. Proxy variables apply to the whole tool, websites included, and sourcecache refuses those. domainfinder already keeps two HTTP clients (`_client` for sources, `_web` for websites, `http.py`); only `_client` may get the proxy. The comparison tests in `tests/live/test_live.py` are skipped until then.
4. WHOIS and DNS listeners on ports 43 and 53: allowed on this machine since 14 Dec 2026 (`net.ipv4.ip_unprivileged_port_start=43`) and tested there on `127.0.0.2:53` and `127.10.0.x:43`. No permanent server runs yet.
5. Under consideration: an RDAP host list from the IANA bootstrap files, a PostgreSQL store, an edge mode, streaming of large answers.

**hypermass has two kinds of traffic, and only one belongs here.** Sources (its `General` and default HTTP clients and the RDAP plugin) are for sourcecache. Active traffic touches the targets and leaves through hypermass's own `active_proxy`; it must never go through sourcecache. `HTTPS_PROXY` alone does not keep them apart in every case: with `active_strict` off and no `active_proxy`, active HTTP probes use the `Probe` client, which follows `HTTPS_PROXY`. Keep `active_strict` on, or give hypermass a separate setting for its source clients only.

## Repositories examined

| Repository | Language | Analysed at |
|---|---|---|
| [structurefinder](https://github.com/prisoner881/structurefinder) | Python (`requests`) | default branch, 3 Dec 2026 |
| [domainfinder](https://github.com/prisoner881/domainfinder) | Python (`httpx`) | 1.9.21, 9 Dec 2026 |
| [dnschecker](https://github.com/prisoner881/dnschecker) | Python (`httpx`) | default branch, 1 Dec 2026 |
| [mailchecker](https://github.com/prisoner881/mailchecker) | Python (`httpx`) | default branch, 1 Dec 2026 |
| [hypermass](https://github.com/prisoner881/hypermass) | Go | `hypermass-1.2` at `0179679` |

How each tool reaches the cache:

| Tool | HTTP client | Honours proxy settings | Trusts an added CA via |
|---|---|---|---|
| domainfinder | httpx, `trust_env=True` | Yes, for websites too | `SSL_CERT_FILE` |
| dnschecker, mailchecker | httpx | Yes, for websites too | `SSL_CERT_FILE` |
| structurefinder | `requests.Session` | Yes, for every request | `REQUESTS_CA_BUNDLE` |
| hypermass | Go `http.ProxyFromEnvironment` | Yes, but its probe clients do too, so use hostname overrides | `SSL_CERT_FILE` |

sourcecache replaces the tools' own caches (owner, 21 Dec 2026). domainfinder keeps no cache of its own when its source and web proxies are set (from b21's company after citigroup.com; `DOMAINFINDER_CACHE=1` brings it back); its old SQLite cache was imported one last time (`sourcecache import-domainfinder`) and archived. structurefinder keeps no cache directory when `--source-proxy` and `--web-proxy` are both set (`STRUCTUREFINDER_CACHE=1` brings it back; branch `feature/one-cache`). mailchecker and dnschecker only share identical lookups within one run, in memory. hypermass stores its findings in Postgres, which is its results, not a cache; its RDAP plugin's disk cache holds only IANA's bootstrap files.

## Session notes for whoever continues

- `service-detection` in hypermass is frozen, per hypermass's own briefing, and must not be touched. Nothing in this project changes any tool's repository.
- The architecture diagram is now a Mermaid chart in README.md. The old `architecture.png`, which showed the edge/core and burst-only design, was removed.
- Tests: `pytest`. The end-to-end tests bind 127.0.0.2 and 127.0.0.3, which works on Linux without setup.
