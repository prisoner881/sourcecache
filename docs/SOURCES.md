# Sources used by the tools

This is the analysis behind sourcecache's source list. It was taken on 9 Dec 2026 from the default branches of structurefinder, domainfinder (1.9.21), dnschecker and mailchecker, and from hypermass at `hypermass-1.2` (`0179679`).

**Scope rule:** every source a tool can use **without an API key** is cached. Sources that need a key are not cached. Requests that carry credentials to a cached host are forwarded through the outbound interfaces but never stored.

SF = structurefinder, DF = domainfinder, DC = dnschecker, MC = mailchecker, HM = hypermass

## Sources used by more than one tool

| Source | SF | DF | DC | MC | HM | Tools | Key | Cached as |
|---|:-:|:-:|:-:|:-:|:-:|:-:|---|---|
| RDAP domain lookups (rdap.org, registry and registrar RDAP servers) | ✔ | ✔ | ✔ | ✔ | ✔ | 5 | none | `rdap_domain` |
| crt.sh | | ✔ | ✔ | ✔ | ✔ | 4 | none | `crtsh` |
| WHOIS, port 43 (whois.iana.org, registries, registrars) | | ✔ | ✔ | ✔ | ✔ | 4 | none | `whois` listeners |
| RDAP IP / network / ASN lookups | | ✔ | (✔)¹ | ✔ | ✔ | 3 | none | `rdap_ip` |
| GLEIF API | ✔ | ✔ | | | ✔ | 3 | none | `gleif` |
| IANA RDAP bootstrap files | ✔ | ✔ | | | ✔ | 3 | none | `iana` |
| Public DNS over HTTPS (dns.google, cloudflare-dns.com)² | | ✔ | ✔ | ✔ | | 3 | none | `doh` |
| certspotter | | | ✔ | | ✔ | 2 | optional | `certspotter` (keyless requests) |
| subdomain.center | | | ✔ | | ✔ | 2 | optional | `subdomain_center` (keyless requests) |
| HackerTarget³ | | ✔ | | | ✔ | 2 | none (free quota) | `hackertarget` |
| SEC EDGAR | ✔ | ✔ | | | | 2 | none | `sec`, `sec_archives` |
| Wikidata | ✔ | ✔ | | | | 2 | none | `wikidata` |
| Microsoft Entra tenant discovery | ✔ | ✔ | | | | 2 | none | `entra` |
| SecurityTrails³ | | (✔)⁴ | | | ✔ | 2 | **required** | not cached |

1. dnschecker defines `ip_owner()` (`src/dnschecker/rdap.py:71`) but never calls it. It finds network owners through Team Cymru DNS instead.
2. DoH is an option (`--dns doh`) or a fallback in all three tools, never their main resolver.
3. Same provider, different questions: hypermass asks HackerTarget `hostsearch`, domainfinder asks `findshareddns` and `reverseiplookup`. The tools share the provider's limits but not its answers.
4. domainfinder's SecurityTrails support is a stub (`src/domainfinder/sources/paid.py:37`) and sends no requests.

## Keyless sources used by one tool (all cached)

| Tool | Source | Host | Cached as |
|---|---|---|---|
| domainfinder | IANA TLD list | data.iana.org | `iana` |
| structurefinder | FDIC BankFind | api.fdic.gov | `fdic` |
| structurefinder | CMS "All Owners" | data.cms.gov | `cms` |
| structurefinder | ProPublica Nonprofit Explorer | projects.propublica.org | `propublica` |
| structurefinder | IRS Form 990 XML | apps.irs.gov | `irs990` |
| structurefinder | Brønnøysund registers | data.brreg.no | `brreg` |
| structurefinder | FINRA BrokerCheck | api.brokercheck.finra.org | `brokercheck` |
| structurefinder | FCC ULS ownership file | data.fcc.gov | `fcc_uls` |
| structurefinder | PUDL FERC Form 1 database | s3.us-west-2.amazonaws.com | `pudl` |
| hypermass | CommonCrawl index | index.commoncrawl.org | `commoncrawl` |
| hypermass | grep.app, the website's own search address (turns programs away with a browser check) | grep.app | `grepapp` |
| (none yet) | grep.app's official MCP endpoint, for programs | mcp.grep.app | `grepapp_mcp` |
| hypermass | ip.thc.org | ip.thc.org | `thc` |
| hypermass | DNSHistory | dnshistory.org | `dnshistory` |
| hypermass | RapidDNS | rapiddns.io | `rapiddns` |
| hypermass | SiteDossier (plain HTTP) | www.sitedossier.com | `sitedossier` |
| hypermass | IPVerse ASN prefix lists | raw.githubusercontent.com/ipverse | `ipverse` |
| hypermass | Wayback Machine index | web.archive.org/cdx | `wayback` |
| hypermass | DuckDuckGo (scrape; turned a program away on 28 Dec 2026) | html.duckduckgo.com | `duckduckgo` |
| hypermass | Ask.com ("Bing" plugin; its search page answered 404 on 28 Dec 2026) | www.ask.com | `ask` |
| hypermass | DNSRepo (moved to dnsarchive.net by 28 Dec 2026) | dnsrepo.noc.org | `dnsrepo` |
| hypermass | Public resolver list | public-dns.info | `public_dns` |
| hypermass | AlienVault OTX, URLScan, DNSDumpster, Zetalytics, Prospeo (keys stripped) | their API hosts | `alienvault`, `urlscan`, `dnsdumpster`, `zetalytics`, `prospeo`, `prospeo_account` |

## DNS sources

| Tool | Source | Zone | Cached as |
|---|---|---|---|
| dnschecker | Team Cymru IP-to-network (ASN) lookups | asn.cymru.com | `dns` (see the README for the two ways in) |

## Keyless sources not cached yet

| Tool | Source | Why not yet |
|---|---|---|
| hypermass | bgp.tools WHOIS (port 43, bulk queries) | Hypermass resolves `bgp.tools` with its own DNS resolvers (`whois/bgptools/plugin.go:62`), so a hostname override cannot redirect it. Needs a hypermass setting or code change; the WHOIS listener already supports its `begin`…`end` queries. |
| mailchecker | About 40 DNS blocklists | sourcecache can ask DNS zones directly (`dns.zones`), but none of the lists is configured: their answers must be fresh, and some restrict how they may be queried. |
| hypermass | Wayback Machine, Ask/Bing, DuckDuckGo | Plugins exist but are not loaded. Search-engine scraping is against their terms. |

## Sources that need a key (not cached)

| Tool | Sources |
|---|---|
| structurefinder | Companies House, SAM.gov, LSEG PermID, Danish CVR (login) |
| domainfinder | WhoisXML reverse WHOIS, ViewDNS, SecurityTrails (stub), DomainTools (stub) |
| hypermass | BinaryEdge, Chaos, LeakIX, VirusTotal, Aviato (loaded); HunterIO, PassiveTotal (not loaded): refused by the proxy until added |

`resources/datasources.yaml` in hypermass also lists names such as Shodan, BuiltWith and C99 that have no plugin behind them.

## Not suitable for caching

Traffic to the targets themselves: website fetches, MTA-STS and BIMI files, TLS handshakes, Hypermass service probes and dnschecker's direct nameserver queries. These must come from the tool's own address and give live answers. They must never pass through sourcecache, which refuses them. (Hypermass sends them through its own active proxy, an unrelated thing.)

domainfinder's direct connection to crt.sh's PostgreSQL database (port 5432) is not HTTP and is not intercepted. sourcecache uses that database itself to answer crt.sh web-API searches when it can (see the README), so tools that only use the web API get the same benefit.

## Reproducing the analysis

```bash
for r in structurefinder domainfinder dnschecker mailchecker; do git clone --depth 1 https://github.com/prisoner881/$r; done
```

```bash
git clone --depth 1 --branch hypermass-1.2 https://github.com/prisoner881/hypermass
```

```bash
grep -rhoE "https?://[a-zA-Z0-9.-]+\.[a-z]{2,}" --include=*.py --include=*.go structurefinder/src domainfinder/src dnschecker/src mailchecker/src hypermass/engine | sort | uniq -c | sort -rn
```

hypermass's loaded plugins are listed in `engine/plugins/load.go`. A plugin needs a key if it reads `Creds` from `datasources.yaml`.
