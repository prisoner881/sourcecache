# Changelog

Versioning: bug fixes and minor changes raise the last number (0.0.x), new features the middle number (0.x.0). The first number changes only for a release the owner designates as major.

## 1.0.1 — 2027-01-02

- **Wikidata's new query service** (`query-next.wikidata.org`, version 2) is known: the same source as `query.wikidata.org` and `www.wikidata.org`, with the one pace and the one pause after a refusal that count for all three together.
- **The cards of other programs can be sorted.** A click on a column's title sorts by it, a second click turns the order round, a third brings back the card's own order. Times, dates and numbers are sorted by what they mean, and a dash always comes last. The browser remembers the choice.
- **Tables in the details of a row can have fixed column widths too** (`"Name|20"`), so that short texts no longer break in the middle of a word.

## 1.0.0 — 2026-12-31

The first stable release: 0.29.2 and 0.29.3 ran for 24 hours, with more than 30 scans at a time, without a crash, an unplanned restart or a serious fix. Only the dashboard changed since.

- **The dashboard stays where you scrolled to.** Each refresh took the cards of other programs out and put them back, so the page was shorter for a moment and jumped. They now change in place, and what is at the top of the window stays there when a card above it grows or shrinks.
- **The columns of all tiles have fixed widths.** Those of Sources, Public IPs, Resting hosts and Requests with a key followed the figures in them and moved at every refresh.
- **The Connections tile says what it counts:** sourcecache's own connections, not those of other programs on the machine.

## 0.29.3 — 2026-12-31

- **A shared limit can use one address only** (`outbound.shared_limits.NAME.interface`). Wikimedia asks its clients not to change addresses; its questions can now leave from one interface, and wait while that one is down. Your settings for a shared limit are merged with the built-in ones key by key (before, naming one limit dropped the others).
- **A contact must be an address.** A tool's User-Agent counted as having a contact when it held an "@" anywhere, so a script's unevaluated shell text was sent as one. Now it takes an e-mail or web address; without one the operator's contact is added.

## 0.29.2 — 2026-12-30

- **Wikidata has one limit for all addresses** (`outbound.shared_limits.wikidata`: a question every 6 seconds). Wikimedia's robot policy counts a client over all its addresses and allows one question at a time; ours went out from every address side by side, until it blocked structurefinder by its User-Agent. Its refusal (403) now rests both of its hosts for 6 hours; before, it was passed on as an answer and the next question followed at once.
- **Cards of other programs can keep their column widths** (`"Name|20"` in `columns`): the columns no longer move when the figures change, and a text that is too long ends in "…".

## 0.29.1 — 2026-12-30

- **GoDaddy's other names share its limit too** (`shared_limits.*.servers`). Wild West Domains, 123-reg, Uniregistrar, Mesh Digital, Blue Razor and dozens of small brands use GoDaddy's own RDAP and WHOIS servers. Asked while GoDaddy had us blocked, they started its 24 hours again: 19 of 20 such restarts since December 24 came within seconds of a question of ours, twelve of them under such a name, so the block never ended. An `rdap.*` or `whois.*` host is now looked up before its first question, and joins the limit (and its rest) when its name leads to a server listed there.

## 0.29.0 — 2026-12-30

- **Hosts that share one limit for all our addresses are treated as one** (`outbound.shared_limits`). GoDaddy counts every address of our network together, over its RDAP and WHOIS servers and Brandsight's: 6 questions a minute, and 10,000 a day, after which it refuses for 24 hours. sourcecache took that for a limit per address, so each refusal was asked again from nine more addresses, on each of the four hosts: thousands of refused questions on December 22 and 23, and refusals only since December 24. Now the four hosts have one pace (a question every 12 seconds), one refusal rests them all until the time it states, and a queue longer than a minute is answered 429 with `Retry-After`.

## 0.28.2 — 2026-12-30

- **The open details panel follows its file.** It asks for the details every 3 seconds (before: when the card itself had changed) and shows the seconds of the last update. It waits while you point at a graph or have text selected.

## 0.28.1 — 2026-12-30

- **Details of a row: the cards line up.** Two cards side by side have the same height, and a long note stays on one line (shortened with "…", in full when you point at it).

## 0.28.0 — 2026-12-30

- **Buttons in the details of a row.** A card's program can offer actions (`actions` in the detail file); the panel asks once more, then leaves the wish in `<card>.d/actions/<row>.json`. The program carries it out and writes back how it went, which the panel shows. sourcecache itself starts and stops nothing.
- **Changes are accepted from this server's own pages only.** A POST to the admin port that a browser sends for another site, or for a name made to point here, gets 403 (this covers `/purge` and `/prune` too). Programs such as curl are not affected.

## 0.27.1 — 2026-12-30

- The dashboard's first row holds all four rings: Database moved up beside Memory, and the tiles are narrower, with the numbers below the ring. The CPU and memory graph has the full width.

## 0.27.0 — 2026-12-30

- **The dashboard shows the connections, beside Network.** In (from the tools to sourcecache's ports) and out (to sources, sites and WHOIS servers): opened per minute, open now, and since the start; a button switches the graph to how many are open at once. TCP only; DNS questions over UDP have no connection. The graphs' minutes from before the update are kept.

## 0.26.0 — 2026-12-30

- **Logs: a page of its own with everything that happened (`/logs`).** sourcecache notes its starts, stops, warnings and errors beside the database; `admin.events` adds the event files of other programs, such as the starts and finishes of the tools' runs. Filters for the kind, the program and the time, a search, and 50, 100, 250, 500 or 1,000 entries per page. Warnings are yellow, errors red. Page 1 renews itself; later pages stand still. Events are kept in UTC and shown in the time zone of the browser.
- A source that rests ten minutes or longer on every interface is now a warning.
- A client that leaves before the admin port has answered is no longer logged as an error.

## 0.25.0 — 2026-12-30

- **A click on a row of a card opens its details beside the page.** The program that writes the card names a detail file per row (`details`); it can hold figures, facts, graphs over time, bars, tables and lists. The panel renews itself with the card, keeps its place, and closes with Esc, ✕ or a second click on the row. `GET /dashboard/detail.json` serves only files the card names, from the folder beside it.
- A card's table keeps its scroll position when the dashboard renews itself.

## 0.24.1 — 2026-12-30

- **Bulk WHOIS questions are sent with their closing line break.** Hypermass leaves it out after `end`; bgp.tools then waited five seconds for more before it answered, and the address's one slot was taken meanwhile. With 40 scans at once thousands of lookups stood in line and the engines, which wait 10 s, went without. An answer now takes 0.3 s.

## 0.24.0 — 2026-12-30

- **A dashboard for the browser: `/dashboard` on the admin port** (`/` leads there). Gauges for the hit rate, processor, memory and disk; graphs of requests, network traffic, refusals and failures over the last 1, 6 or 24 hours; charts and a table of the sources; every outbound address; the hosts and keys that rest. It renews itself every ten seconds, dark by default with a light theme. It loads nothing from outside.
- Its figures (`/dashboard.json`) come from memory, the count of stored answers (once a minute) and the kernel's counters: unlike `/stats` they cost next to nothing. The minutes behind the graphs are kept in `<database>.dashboard.json`, so a restart does not empty them.
- **Other programs can add a card** (`admin.panels`: JSON files with a title, a few facts and a table).

## 0.23.5 — 2026-12-30

- **Opening `/stats` no longer stops all lookups for seconds.** Working out how each host behaves (`learned`) from two weeks of records took about seven seconds on a busy cache, on the event loop, where no other request was answered meanwhile. It now runs beside it, and a result is kept for a while when it was slow to make. Right after a start `learned` can be empty until the first result is there.
- **The stored answers are counted from an index**: 0.2 seconds instead of 5 for a million answers. The first start builds the index (a few seconds) in place of the one it replaces.

## 0.23.4 — 2026-12-30

- **Many requests waiting for one slow source no longer hold up everything else.** Each time the source could be asked again, all of them woke up, each compared every interface, and one was sent. With some thousands waiting that took a whole processor core; other lookups timed out, their callers asked again, and the pile grew. Requests for a host now wait in line, first come, first served, and only the first one looks for a free slot. One that has already tried some interfaces waits beside the line, so it cannot hold up those behind it.
- **The database's journal is cut back to 8 MB after it grew.** Writing over old parts of a large journal that were no longer in memory made the system read them from disk first, and on a slow disk every lookup waited for that. The database also keeps 256 MB of its pages in memory instead of 2 MB.

## 0.23.3 — 2026-12-29

- **Starts promptly after the machine was restarted.** With nothing in memory yet, sourcecache read two tables of several hundred thousand rows from disk before it opened its ports, and the first clean-up read them again on the thread that looks answers up: a minute and a half until it listened, and as long again until it answered. Start-up and clean-up now find their few rows through indexes, and the rotation's history is read in the background.
- **Repeated `/stats` requests share one count.** A caller that gave up after two seconds and asked again started another count every time; they queued up and slowed every other answer for minutes.

## 0.23.2 — 2026-12-29

- **`/stats` no longer holds up other answers.** Counting the stored answers takes about nine seconds on a database of 960,000, and it ran on the one thread that also looks answers up: DNS and page requests waited up to five seconds, long enough for a tool to conclude that the cache was down. Reports now have their own thread and read-only connection.

## 0.23.1 — 2026-12-28

- **WHOIS answers are no longer mistaken for refusals because of their terms of use.** Every answer for .uk, .io, .me, .asia and other endings run by the same registry company mentions query limits in its legal text. sourcecache took that for a refusal: it asked again from other addresses, rested each of them, passed the answer on but never stored it. A reply now counts as an answer when it says "not found" ahead of that wording, or holds the dated record of the domain asked about.

## 0.23.0 — 2026-12-28

- **Requests with a key are tracked by key, not by address.** A key's quota is the same from every address, so spreading gains nothing. Each key now goes out from one fixed address (another stands in only when that one cannot connect), a refusal is final for that request, and the key rests exactly as long as the source says. Until now a refused key was repeated from up to nine more addresses, counted against each of them, and rested the source for tools that ask without a key.
- Requests without a key are unchanged: spread over all addresses, tracked per address.
- `/stats` has `keys`: sent, refused and remaining rest per key, named by a short digest; the key itself is never shown or stored.

## 0.22.0 — 2026-12-28

- **Hypermass's crt.sh searches (`?CN=`) are answered from domainfinder's (`?q=`) when those are stored.** The two tools asked about the same domains in different words, so each domain was asked twice. On 15 domains with both answers stored, the derived one missed nothing. With nothing stored, `?CN=` takes the database route like the others; the web API often needed longer than the 15 seconds Hypermass waits.

## 0.21.0 — 2026-12-28

- **Which tool asked what** (`listen.use_log`, off by default): one JSON line per request of a tool that names itself, with the time, tool, source, host, a short key of the question and how it was answered. It shows which answers one tool's request saved another. A tool names itself with the user part of the proxy address, which `/discover?as=NAME` hands out. Requests without a name are not logged; the question itself is not kept.

## 0.20.3 — 2026-12-28

- **A normal answer no longer carries `Retry-After`.** Cert Spotter ends every list with "ask this again in an hour"; Hypermass took that for a limit and held back every other domain of the enumeration, and a cached answer repeated it for a day. Refusals keep the header.
- **SubdomainCenter's 503 is asked once more** after 2 seconds (new per-source setting `retry_status`): it answered the same questions minutes later.

## 0.20.2 — 2026-12-28

- **Grep.App rests 2 minutes, not 30, after "Too many requests".** Its limit looks like the service's own load, not one address's: two public addresses were refused within 0.2 s. Half an hour's rest cost most of a Hypermass enumeration. New per-source setting `host_backoff`.
- The log names the question when the system's resolver does not answer it.
- `dnsrepo` is gone: the site moved to dnsarchive.net, its API is for paid plans only, and Hypermass 1.2.2 no longer asks it.

## 0.20.1 — 2026-12-28

- Only the sources Hypermass uses in its current configuration (owner): `wayback`, `duckduckgo`, `ask` and `public_dns`, added in 0.20.0, are gone again, because Hypermass does not load those plugins. 0.20.0 never ran.

## 0.20.0 — 2026-12-28

- **The rest of Hypermass's sources.** New: `alienvault`, `urlscan`, `dnsdumpster`, `zetalytics` and `prospeo` (with keys, which go upstream but never into the cache), and `wayback`, `duckduckgo`, `ask`, `dnsrepo` and `public_dns`. Until now the proxy refused these hosts, so a Hypermass engine pointed at sourcecache would have lost them. None is asked again from another address after a refusal: a key's quota is the key's, and a site that turns programs away does so on purpose.
- Prospeo's credit balance is always asked fresh. Its answers name people, so they are deleted when they expire instead of being kept as stand-ins.
- Not added, because no key is in use: BinaryEdge, Chaos, LeakIX, VirusTotal, Aviato, HunterIO and PassiveTotal. Their hosts are still refused by the proxy.

## 0.19.1 — 2026-12-28

- **Answers at once after a machine restart.** After a reboot sourcecache accepted connections but answered nothing for about four minutes: its first cleanup of expired answers read hundreds of thousands of rows from a cold disk, in one piece, while every lookup waited. The cleanup now finds its rows in an index alone (`source, expires_at`, replacing the one on `source`; built once at the first start) and works in small steps with lookups in between.
- **Public addresses are learned when the interfaces get one.** Started before DHCP was done, sourcecache never learned its public IPs until the next restart, so refusals and rotation were kept per interface name instead. It now waits up to 15 seconds for the first addresses at start-up, and asks for any still unknown every minute.

## 0.19.0 — 2026-12-27

- **grep.app through its official interface for programs.** The website's own search address (`grep.app/api/search`), the only one configured until now, turns every program away with a browser check, whatever its IP: 23 requests recorded, no answer. grep.app offers programs a separate endpoint, `mcp.grep.app` (MCP over HTTP, no key), which answers. It is now the source `grepapp_mcp`: searches are POSTs, cached for a day by their body. It reports every failure, its own rate limit included, inside a 200 answer; those are recognized and never cached. It gives at most 10 results per search, without further pages.
- The live tests ask the official endpoint instead of the website, which no longer gets a daily request from us.

## 0.18.7 — 2026-12-25

- **A long wait stated by a source is no longer doubled.** When a source refuses every address several times in a row, sourcecache doubles the rest each time. It also did that with a daily quota's own reset time: GoDaddy's and Brandsight's RDAP servers said "again in 18.7 hours" and were rested for 24, five hours into the new quota. A stated wait of an hour or more is now kept as stated; shorter ones still double.

## 0.18.6 — 2026-12-25

- **A crt.sh window answered from a cut-off web API answer says that it is cut off.** When crt.sh's database gives up on a window, the web API's rows are filtered to it. For a large organisation those are an arbitrary 10,000 of the whole search, so the window could come back with few rows or none and nothing to show that more exist: a search for one half-year of a large company's certificates returned an empty list. Such an answer now carries `X-Crtsh-Limit` equal to the rows in it, which a client such as domainfinder reads as cut off, so it can split the window. In domainfinder's last full re-run 21 of 398 companies had at least one filtered web answer.

## 0.18.5 — 2026-12-24

- **An HTML error page from an RDAP or JSON source no longer hides the answer already held.** On 24 December the .ng registry's RDAP server gave its web server's own "404 Not Found" page for every domain, registered or not. sourcecache did not store the page but passed it on, and two domainfinder runs lost the registrant of a .ng domain although a copy from days before was held. The held copy now stands in (marked `STALE`), as it does for a 429 or a 5xx. An RDAP server's own 404 ("not registered") still counts as an answer, and with no copy held the page is passed on as before.

## 0.18.4 — 2026-12-24

- **sourcecache no longer runs out of open files.** A process starts with room for 1,024 open files, connections included. At 1:11 AM on 24 December two large domainfinder runs (Salesforce and Honeywell) together went past that, and for four minutes sourcecache could accept or open almost nothing; Honeywell's run lost nameserver and mail evidence for it. The process now raises its own limit at the start, up to 65,536 or what the system already allows it (no system setting changes). `/stats` gives `open_files`: how many are open, and the limit.
- **Being out of open files is not taken for lost addresses.** The check of the interfaces' addresses needs a file of its own; when it could not have one, every interface was marked as without an address (13,673 times in those minutes). The known addresses are now kept.

## 0.18.3 — 2026-12-23

- **A connection crt.sh's database does not accept is tried again from another interface.** On the afternoon of 23 December a busy crt.sh:5432 dropped about one connection attempt in ten, from no address in particular (its web port and other hosts were fine). Each drop cost 15 seconds and counted as a failure, and three in a row paused the database for 10 minutes: 75 searches went to the web API in two hours. An attempt now ends after 8 seconds and is repeated elsewhere (once; twice for a search with its own limit or window). Only a search that fails on all of them counts as a failure.

## 0.18.2 — 2026-12-23

- **A retry time written like `22h18m2s` is understood.** GoDaddy's and Brandsight's WHOIS servers refuse with "Rate limit exceeded. Try again after: 22h18m2s." The reader wanted a space before the number, not a colon, and a single unit, so the stated time was missed and each address asked again after the default 60 seconds: hundreds of refusals a day against a limit that had said when it would end. Durations with a colon, and with hours, minutes and seconds together, are now read, and the address rests for the stated time (at most a day, as before).

## 0.18.1 — 2026-12-23

- **crt.sh windows by expiry date read only their own part of the database.** crt.sh's certificate table is partitioned by `coalesce(x509_notAfter(CERTIFICATE), 'infinity')`. The windows used plain `x509_notAfter()`, so every window read all 27 partitions and a large organisation's windows ran into crt.sh's 1-minute statement limit. They now use the partition expression.
- **A window on `crt.sh/json` is honoured.** `/json?O=…&not_after_from=…` went to the web API, which ignores the window, and the unfiltered rows were stored as that window's answer. It is now the same search as `/?…&output=json`. A malformed limit or window is no longer sent to crt.sh, and its answer is not stored.

## 0.18.0 — 2026-12-22

- **crt.sh searches can be split into windows.** The largest organisations (Verizon, Oracle, Adobe, JPMorgan Chase, Walmart) reach crt.sh's row limit even at 50,000 rows, and a search past its limit returns an arbitrary part, a different one each run. In domainfinder's b21 re-run that alone moved dozens of owned domains between runs. A search may now name a window: `&not_after_from=YYYY-MM-DD` / `&not_after_to=YYYY-MM-DD` (certificate expiry, from inclusive, to exclusive) and `&id_from=<n>` / `&id_to=<n>` (crt.sh certificate IDs, the same way). The window becomes part of the database search, so a tool can split a cut-off search into windows that each fit and merge them. A windowed search is answered like one with its own row limit (`&limit`, else 10,000): database only, cached as its own search. When the database cannot answer, the web API's rows filtered to the window are given (`X-Crtsh-Route: web (filtered to the window)`) and never stored. The web API never sees the window parameters. A malformed window value sends the request to the web API untranslated.

## 0.17.3 — 2026-12-22

- **A tool that names itself without a contact gets the operator's contact added to its User-Agent.** structurefinder without `--contact` sends a bare `structurefinder/0.22.0`. Wikimedia's robot policy answers that with 403, so through the cache rotary.org went unresolved; a direct run happened to get through from the machine's own address. A tool's own User-Agent is still kept. When it holds no e-mail or web address, the configured `user_agent` (the operator's name and contact) is appended in parentheses, so the request identifies both the tool and who runs it. Generic User-Agents (curl, python-requests, ...) are still replaced by it, as before.

## 0.17.2 — 2026-12-22

- **A DNS blocklist's refusal is relayed but not kept.** Blocklists answer 127.0.0.1 (URIBL, SURBL) or an address in 127.255.255.0/24 (Spamhaus, Sender Score) when they refuse a resolver: one they block, or one over its free volume. That answer belongs to that moment. The DNS listener kept it for its TTL, and URIBL's refusal of its own test entry made a later mailchecker run drop URIBL as "refusing this resolver" for 35 minutes. RFC 5782 says 127.0.0.1 is never a listing, so such answers are now passed on without being stored (`not_stored`: "a blocklist's refusal code"). Real listings are kept as before.

## 0.17.1 — 2026-12-22

- **`/discover` on the admin port, without a token.** It returns the proxy, web and DNS addresses, the CA certificate and how to ask for fresh data. The tools use sourcecache by default (owner, 22 Dec): at start-up they ask `/discover`, use the cache when it answers and go direct when it does not, with no settings of their own. Nothing in it is secret: local addresses and a public certificate.

## 0.17.0 — 2026-12-22

- **Fresh data on request (owner, 22 Dec).** When a target organization has just changed (bought or sold, a new registrar), a tool can ask for every answer fresh, even unexpired ones.
  - HTTP, on the source and web ports: `X-Source-Cache-Fresh-After: <run start>`, or the standard `Cache-Control: no-cache` / `max-age=<n>`.
  - WHOIS: the same header on the CONNECT to port 43.
  - DNS: EDNS option 65432 (Unix milliseconds).
  - An answer stored before that time is fetched again and stored. Later repeats in the run, and other tools, get the new copy, so each answer is refreshed once per run.
  - If the fresh fetch fails, the old copy is given, marked STALE. `/stats` counts `refreshed` per source.
  - The tools still need a switch that sends it (for example `--fresh`).
- **Paid APIs are cached with their keys stripped (owner, 22 Dec).** New sources `securitytrails`, `whoisxml`, `domaintools` and `viewdns`; `certspotter`'s optional key is stripped too. New source settings:
  - `key_params`, `key_headers`, `key_json`: where a source's key travels. The key goes upstream but never into the cache key or the database, so one paid answer serves every tool for 7 days (then stands in like any other).
  - `max_tries`: a key's quota is the key's, so a refusal is not tried again from other addresses.
  - Error answers that come with HTTP 200 are not stored.
  - Before, those hosts were "not a source" and domainfinder asked them directly, uncached since its own cache went off.

## 0.16.1 — 2026-12-22

- **RDAP servers named by registries and by IANA are learned and served.** Registries' RDAP answers name the registrar's RDAP server in a `related` link. Thirteen of the 223 named this way fit no host pattern (`cart-before.porkbun.horse`, `www.webnames.ca`, `api.unstoppabledomains.com`, `www.above.com`, `whois.ename.com`, `whois.co.kr`, ...). Some ccTLD registries in IANA's RDAP bootstrap file (`keetmans.omadhina.co.na`, `whois.sr`, `whois.kyregistry.ky`) did not fit either. sourcecache refused them as "not a source", so domainfinder asked them directly, uncached and unshared.
  - Each base URL named in a stored registry answer (source `rdap_registrar`) or in IANA's `dns.json` (source `rdap_domain`) is now served. Only RDAP lookups under that base are accepted (`domain/`, `entity/`, `nameserver/`); the same host's website stays refused.
  - Addresses, `localhost` and plain HTTP are never learned.
  - The bases are kept in the database (`meta` table), so a restart keeps them. On the first start, the answers already stored are read once to learn the servers they name.

## 0.16.0 — 2026-12-22

- **Fallback copies are kept until they are 90 days old** (owner, 22 Dec). New setting `cache.keep_for` (default `90d`, at most `120d`), counted from when an answer was fetched. Each source now keeps an expired answer for 90 days minus its own lifetime, to stand in (marked STALE) when a fresh lookup fails, refuses or rests. It is still never used while the source answers.
  - Before, it was kept 30 days after expiry; web pages 7 days, HackerTarget 60 days.
  - Now: crt.sh and domain RDAP are kept 87 days after expiry, WHOIS, network RDAP, HackerTarget and other 7-day sources 83 days, web pages 60 days.
  - DNS answers (`dns_lookup`, `dns_direct`) keep their 1 day (RFC 8767: addresses change). They are now also pruned 1 day after expiry, not after 30 days: older ones could never stand in.
  - A source's own `stale_for`, `web.stale_for` or `cache.stale_for` still sets a time after expiry instead.
  - Answers already deleted by the pruner are not brought back. Those still kept now stay longer, so the database grows by what it would otherwise have deleted.

## 0.15.13 — 2026-12-22

- **A crt.sh pooler that stays full no longer pauses the database.** An ordinary crt.sh search that finds crt.sh's connection pooler full twice goes to the web API, as before, but this no longer counts as a database failure. On the night of 21–22 Dec, 63 such searches counted as failures. Three in a row paused the database for 10 minutes, and 82 more searches went to the web API with it. A full pooler means crt.sh is busy for everyone; the database is not broken. Patient searches (with their own row limit) still wait out a full pooler, as in 0.15.10.

## 0.15.12 — 2026-12-21

- **Registrars' RDAP servers whose names lack "rdap" are a source.** CSC's `apis.cscglobal.com/dbs/rdap-api/v1/` and Alibaba's `whois.aliyun.com/rdap/` are named by registries' RDAP answers (SGNIC, Identity Digital, Radix, GMO, CNNIC), but no RDAP host pattern matched them, so sourcecache refused them and domainfinder asked them directly, uncached ("asked directly: apis.cscglobal.com, whois.aliyun.com"). With domainfinder's own cache gone, they are now source `rdap_registrar`: only their domain and entity paths (whois.aliyun.com also serves web pages), kept 3 days like other domain RDAP answers.

## 0.15.11 — 2026-12-20

- **A large crt.sh search that crt.sh cancels is asked again at 10,000 rows, from the database.** crt.sh's own statement timeout cancelled 13 of domainfinder's 50,000-row searches in the first hour of re-run b19. The same search with the web API's row limit is far lighter, and its rows still come from the database (the web API often fails outright for large organisations). It is marked `X-Crtsh-Route: database (limit 10000)` and `X-Crtsh-Limit: 10000`, so the tool knows the answer is cut at 10,000; earlier cut-off answers are merged as usual.

## 0.15.10 — 2026-12-20

- **crt.sh searches with their own row limit wait for the database instead of falling to the web API.** In domainfinder's re-run b18 (Dec 17-18), 33 of 398 companies lost their crt.sh searches: crt.sh's connection pooler was full 234 times, each pair of full tries counted as a failure, three failures paused the database for 10 minutes (109 times, about 18 hours in all), and the searches went to the web API, which fails for large organisations (Autodesk lost 185 owned domains, Kaplan 167, KPMG 45). A search with `limit` now asks the database even while it is paused, waits out a full pooler (3, 6, 12, 20 s between tries) without counting it as a failure, and has 240 s (was 300) so that the web API still fits in domainfinder's 360 s when the database cannot answer.

## 0.15.9 — 2026-12-20

- **A URL httpx will not send, and a TLS failure, are ordinary errors.** On the web port they reached the tool as "internal error" (500) with a traceback in the log: an address httpx refuses to parse (Dec 17), and sites that demand a client certificate (Dec 18). Now a 400 and a 502 marked `X-Source-Cache: ERROR`.

## 0.15.8 — 2026-12-17

- **Freed memory is handed back to the system every prune interval (glibc `malloc_trim`).** With domainfinder's re-run on the web port the process still grew by about 50 MB an hour while Python's own objects stayed near 20 MB (`/debug/memory`): answers and pages of up to several MB, read and freed on several threads, fragment the C heap. When more than 10 MB comes back, the log says how much.

## 0.15.7 — 2026-12-17

- **A client's TLS connection that does not close properly is aborted after 5 seconds.** `/debug/memory` showed TLS buffers for 212 client connections in memory while 19 were open (27.8 MB, growing about 26 MB an hour with domainfinder's re-run on the web port): a client that drops the connection without closing TLS leaves the TLS layer waiting. `/debug/memory` now also counts the TLS connections in memory by state.
- The tests' own `free_port` test no longer fails when port 21001 is in use on the machine.

## 0.15.6 — 2026-12-17

- **The web port's sites no longer fill memory.** Choosing an interface for a host stored a state for every interface (47), used or not: with domainfinder's re-run on the web port, 120,000 such states an hour for 2,500 new sites (found with `/debug/memory`). Now only the interface chosen gets one. And what is kept about any host (its per-interface states and lock) is forgotten after 30 idle minutes when it is not resting, including the states reloaded at start-up; sources keep their reported rotation counts.

## 0.15.5 — 2026-12-17

- **`GET /debug/memory`** on the admin port: the sizes of the service's tables (requests in flight, per-host state, TLS contexts...), the process's size and, when the service was started with `SOURCECACHE_TRACEMALLOC=1`, the 25 places where Python allocated the most. To find what grows when the web port serves thousands of sites.

## 0.15.4 — 2026-12-17

- **Less memory and less work per request with thousands of sites on the web port.** Each site's TLS context (about 35 KB) was kept up to 4,096 of them, dropping the oldest created rather than the least recently used: with domainfinder's re-run on the web port, the service grew by about 75 MB an hour. Now at most 1,024 are kept, least recently used dropped first. And each request no longer scans the rest state of every host and interface seen (tens of thousands with sites): the states are indexed by host.

## 0.15.3 — 2026-12-17

- **A nameserver that refuses a question is asked once, and its refusal passed on.** For questions put to one particular nameserver (domainfinder's re-run b18), a REFUSED reply was taken for a block on that address: the question went to two more interfaces, and each was recorded as "blocked" (15 such records an hour for each of several nameservers). A nameserver refuses questions about zones it does not serve (a lame delegation), the same from every address: the reply now goes back to the tool at once, not stored and not counted against the interface.

## 0.15.2 — 2026-12-17

- **HackerTarget's answers are kept 60 days after they expire** (`stale_for: 60d` on the source): domainfinder's re-runs answer HackerTarget from the cache only (`only-if-cached`), and its own cache kept those answers up to 60 days. Expired answers are now pruned per source, so one source's longer `stale_for` no longer keeps every other source's expired answers that long.

## 0.15.1 — 2026-12-16

- **A site whose name does not exist is asked once, and counts against no address.** On the web port, candidate domains that no longer resolve were tried from two interfaces and recorded as refusals from both (235 in an hour of domainfinder's test). A failed name lookup is the same from every interface: the request now ends at once with a 502 ("no such host"), marked `X-Source-Cache: ERROR`, and nothing is recorded against the interface. (The same as 0.10.6 did for WHOIS servers.)

## 0.15.0 — 2026-12-16

- **`Cache-Control: only-if-cached`** (RFC 9111): the stored answer, fresh or kept after expiry (marked `STALE`), and never a request upstream; a 504 marked `X-Source-Cache: NOT-CACHED` when there is none. domainfinder's re-runs answer HackerTarget from the cache only, to spend none of its quota; without a cache of its own, domainfinder asks sourcecache this way.

## 0.14.0 — 2026-12-16

- **Questions for one particular nameserver go through the DNS listener too.** A question carrying EDNS option 65431 (port and IPv4 address) is put to that server itself, from the outbound interfaces in turn, and its reply is returned as the server gave it and cached per server for its records' TTL. domainfinder asks a domain's own nameservers whether they are authoritative and its registry's for the delegation (45,000 such answers in its cache); those were the last lookups it had to make, and cache, itself.

- **The import brings over domainfinder's web pages and crt.sh database searches.** Its `PAGE` entries (each redirect hop and the final page) go to the web port's cache (when `listen.web` is set), and its `CTDB` entries become the same searches with the `limit` extension, so domainfinder can run without a cache of its own and still find its earlier answers. Bot checks and pages domainfinder may have cut off (600,000 characters) are skipped; answers that expired within `stale_for` are kept to stand in.

## 0.13.0 — 2026-12-16

- **crt.sh database searches with their own row limit.** `&limit=<n>` (at most 100,000) on a crt.sh search runs it on the database with that limit instead of the web API's 10,000, with up to 300 s to answer: domainfinder's database searches (50,000 rows) can now come through sourcecache instead of its own connection to port 5432 and its own cache. A cut-off answer keeps the rows earlier cut-off answers saw; when the database fails, an earlier database answer stands in, with what the web API adds, and the web API's own cut-off answer is never stored under the search. domainfinder's rules, now in one place.

## 0.12.0 — 2026-12-16

- **The web port: company web pages, fetched and cached.** The owner decided on 16 Dec 2026 that the web pages domainfinder, structurefinder, mailchecker and dnschecker read may be fetched and cached by sourcecache (hypermass's active traffic keeps its own active-proxy-egress). `listen.web` opens a second proxy port for them; the proxy port stays sources-only. Pages are spread over the outbound interfaces, redirects are passed on hop by hop, the tool's User-Agent is kept, and a page lives 30 days (`web.ttl`). Bot checks, 429s and 5xx answers are never stored; a copy at most 7 days old (`web.stale_for`) stands in for them and for a dead site, and a bot check is never retried from another address. A site that refuses connections fails after 2 interfaces with a 502 marked `X-Source-Cache: ERROR`. Sites are left out of what is learned. This takes over domainfinder's page cache, its largest part (56,000 pages).

## 0.11.0 — 2026-12-16

- **An expired answer stands in when a lookup fails.** Expired answers are now kept for `cache.stale_for` (30 days, like domainfinder's own cache; a source may set `stale_for`) instead of being pruned at once. When the source fails, refuses, rests or answers 5xx or 429, the last answer is given, marked `X-Source-Cache: STALE`, with `Age` and `Warning: 110`; while the source answers, it never is. The same holds for WHOIS (a failed, empty or rate-limited server: the earlier real answer beats the refusal text or an empty reply) and for ordinary DNS names (RFC 8767 serve-stale: when the resolver fails or says SERVFAIL, an answer that expired at most `dns.stale_for`, 1 day, ago, with a 30 s TTL). This is the first step to making domainfinder's own cache unnecessary: domainfinder falls back to older answers this way, and the import now brings them over too (an answer that expired within `stale_for` is imported instead of skipped). `/stats` counts them per source (`stale`).
- A WHOIS server that closes without a word now counts as a failed lookup (it was returned as an empty answer).

## 0.10.6 — 2026-12-16

- **A WHOIS server name that does not exist is asked once, not from three interfaces, and not again for ten minutes.** domainfinder followed a referral to `gcd.com.whois`, a name with no address; each of its 38 questions in an hour tried three interfaces (114 tries, each recorded as a refusal against that IP). A failed name lookup is the same from every interface, so it now ends the question at once with the empty answer, without counting against the interface; a temporary lookup failure still ends that one question only.

## 0.10.5 — 2026-12-16

- **A resolver reply that dnspython cannot read is passed on as it is, without an error in the log.** The DNS listener's cache read the system resolver's reply for ordinary names and logged a traceback when it could not (seen 6 times overnight: a compression pointer where dnspython forbids one), then asked the resolver a second time. Now such a reply is counted as "unreadable reply", not stored, and the client's own question is relayed once more as before, quietly.

## 0.10.4 — 2026-12-15

- **While every interface rests for a host, the answer is 429 with Retry-After, not 503.** Tools treat a rate limit as "wait and ask again later" and a 503 as a failure. Found by running domainfinder through sourcecache: GoDaddy's RDAP server limits a whole network; with the 503 domainfinder gave up on two registrants (and their review rating) that it gets directly, where GoDaddy's own 429 makes it retry the registrar at the end.

## 0.10.3 — 2026-12-15

- **A host that is down fails fast.** After four interfaces without a connection (or 30 seconds of trying), a request gets its 502 at once, and for the next minute each request tries one interface only. When a registry's RDAP server went down overnight, each request tried ten interfaces at up to 15 seconds each, two and a half minutes, long after the tool had given up.

## 0.10.2 — 2026-12-14

- **Burst limits on a whole network** (rdap.networksolutions.com, rdap.gmoregistry.net: "Retry-After: 0" from one address after another) get a short pause between tries and at most five tries. Ten addresses used to be refused within half a second, where a second's wait would have done.

## 0.10.1 — 2026-12-14

- Learning: a source counts as flaky from 5% failed requests, not 1%. rdap.verisign.com was called flaky for a few failed connections in a hundred.

## 0.10.0 — 2026-12-14

- **WHOIS through the proxy port**: `CONNECT <server>:43` is answered by the WHOIS cache, for any WHOIS server and without a listener or hostname override for each. domainfinder uses about 160 servers.
- A WHOIS server that cannot be asked now gives a closed connection instead of a line of text, which a tool could store as the server's reply. After three interfaces without a connection the server counts as down; it used to be tried from all of them.
- **A stated retry time sets the host-wide rest.** When a source refuses every interface tried and says each time when to come back, it rests that long (at least `default_cooldown`, doubling if it keeps refusing), not 30 minutes. Some registrars limit a whole network and ask for 60 seconds.
- **A stuck request no longer holds everyone up.** RDAP and DNS-over-HTTPS requests without an answer after 8 and 4 seconds (`stall`, per source) are sent again from another interface. A tool's retries used to join the stuck request and wait with it, up to two minutes.
- Questions to the ordinary DNS resolver are sent again every 2 seconds, in case a packet is lost.

## 0.9.0 — 2026-12-14

- **Sources only.** Requests for anything that is not a source are refused, never relayed: CONNECTs get a 403, plain-HTTP requests a closed connection. They are logged and counted as `(refused)`. Until now target websites were tunnelled through when a tool sent everything to the proxy. `passthrough` is gone; `passthrough: direct` is an error.
- **RDAP servers are matched by whole labels** (`rdap.*`, `*.rdap.*`, …) and only for RDAP paths. `*rdap*` also matched ordinary websites (cardapplication.com).
- **DNS cache for ordinary names** through the DNS listener: answers are kept for their records' TTL (at most `dns.max_ttl`, 7 days; "no such name" at most 3 hours). Only the ordinary resolver is asked.
- **Longer lifetimes**, as in domainfinder's own cache: domain RDAP 3 days (was 1); GLEIF, SEC lookups and WHOIS 7 days (were 1), even when the source states less. "Not found" stays at 1 hour.
- When the ordinary resolver does not answer, the listener says so after one wait instead of two.

## 0.8.4 — 2026-12-14

- rdap.org's "No RDAP service is available" (a 404 for every domain of a TLD without RDAP, such as .de or .cn) is kept as long as other RDAP answers, not for the one hour a "not found" is. It says nothing about the domain itself. domainfinder asks rdap.org about 3,900 such questions a day.

## 0.8.3 — 2026-12-14

- **Browser checks are recognized** (Vercel, Cloudflare: "verifying your browser"). They turn programs away whatever their address, so the request is not repeated from other interfaces and the host rests at once. grep.app answers this way on every page.
- **sitedossier works.** Its 403 was taken for a per-IP block, but it only means a page number that does not exist: pages are `/parentdomain/<domain>`, then `/101`, `/201`, ..., not `/1`, `/2`. A 403 no longer moves between interfaces there.
- `limits.total_interval`: seconds between requests to a host over all interfaces together, also across restarts. sitedossier's robots.txt asks for 60.

## 0.8.2 — 2026-12-13

- DNS zones: after two questions in a row that a zone's servers did not answer, they are left alone for a minute and the ordinary resolver answers at once. During an outage every question used to wait 3 seconds first.

## 0.8.1 — 2026-12-13

- DNS zones: 1 second per try instead of 2, so that the ordinary resolver is asked after at most 3 seconds. Team Cymru's servers are silent for seconds at a time.

## 0.8.0 — 2026-12-13

- **DNS sources.** Zones under `dns.zones` (first: Team Cymru's IP-to-network lookups, `asn.cymru.com`) are asked at their own name servers, from every outbound interface in turn, and cached for their records' TTL. Reached through DNS over HTTPS via the proxy, with nothing to set up, or through a DNS listener (`dns.listeners`, UDP and TCP) that relays all other names to the system's resolver. Whenever a zone's servers fail, the ordinary resolver answers. Refusals and outcomes are recorded like any other source's.

## 0.7.2 — 2026-12-13

- **The rotation goes on across restarts.** When each host was last asked from each public IP is kept in the cache database (`last_use`), and the IP unused the longest goes next. Every process used to start with the same interface, so a source asked once per process used only 1 or 2 of 47 IPs.

## 0.7.1 — 2026-12-13

- A source's own "not found" status (`negative_status`, such as Entra's 400 for an unknown tenant) counts as an answer when learning what sources do.

## 0.7.0 — 2026-12-13

- **Learning what sources do.** Every upstream outcome is counted per host, public IP and 10-minute slot (`outcome` table, kept 30 days). From the counts, `sourcecache limits` and `/stats` (`learned`) say what each source seems to do: a rate limit per IP (with how many answers one IP got before it was refused, and how long until it answered again), a block, an outage, overload, flakiness, offline, or no limit seen, each with a confidence. It only reports; it does not steer requests.

## 0.6.5 — 2026-12-13

- **Fix: interface addresses are followed.** For interfaces given by name, the address was read only at start, so a DHCP lease renewed with another address left a running server unable to send from that interface ("Cannot assign requested address"). Addresses are now re-read before each use; an interface without an address is skipped until it has one, and never falls back to the default route. If no interface has one, a request waits up to 15 seconds, then gets a 502.
- An interface without an address no longer stops sourcecache from starting. One that does not exist still does.
- **Fix:** stopping no longer waits (up to 5 minutes) for tools' idle connections to close: answers under way get 5 seconds.
- Tests: one slow connection no longer fails the load-balancing live test; test servers use ports that outgoing connections cannot take.

## 0.6.4 — 2026-12-10

- **Fix:** when crt.sh's database accepted a connection but never replied, the request was dropped instead of going to the web API: the timeout has no message, and logging it raised an error. Any unexpected error in the database route now falls back to the web API.
- An unexpected error inside sourcecache is answered with a 500 (`X-Source-Cache: ERROR`) and logged, instead of closing the tool's connection.

## 0.6.3 — 2026-12-10

Fixes to host-wide rests:

- A host that answers again starts over at `outbound.host_backoff` in later processes too. The reset was only in memory, so the next process went on doubling.
- The doubling count is remembered past a full-day rest. It looked back 24 hours, so a host resting a day fell back to 30 minutes.
- Requests refused at the same time double the rest once, not once each.
- "Not found" (404/410, unless it is an HTML page) counts as an answer.

## 0.6.2 — 2026-12-10

- Rotation stats count only real answers as `rescued` / `rescued_later` (a 2xx, or a redirect somewhere other than the home page), and only those end a host's run of host-wide rests. dnshistory's hiatus redirects were being counted as rescues.

## 0.6.1 — 2026-12-10

- dnshistory.org no longer rotates interfaces on a redirect to its home page. The site is on hiatus ("We are currently taking a hiatus"): every page redirects to that notice, from every IP. 0.4.0 took the redirect for a per-IP block, so each request was retried on up to every interface. A redirect to the home page is still never cached. The live test reports the hiatus.

## 0.6.0 — 2026-12-10

- **At most `outbound.max_tries` interfaces per request** (default 10). With 47 public IPs, a refused request was tried on every one; now its refusal goes back to the tool after 10.
- **A host that refuses every interface tried rests on all interfaces** for `outbound.host_backoff` (default 30 min), doubling each time it happens again (1 h, 2 h, ...) up to `outbound.host_backoff_max` (default 1 day), and starting over once it answers. Only real refusals count, not connection failures. Recorded as a `host_backoff` event (interface `*`) and restored at start, with the doubling count from the last day's events.

## 0.5.2 — 2026-12-10

- Rotation stats: `rescued_later` counts answers from one interface while others rest after earlier refusals from that host (`rescued` only counted rescues within one request). Found when HackerTarget, its quota spent on the first five VLANs, answered from a newly added one.

## 0.5.1 — 2026-12-10

- **Daily quotas rest until their reset**: per-source `rate_limit_reset_utc: "HH:MM"` rests a refused IP until the next reset instead of a fixed time (unless the source states a retry time). HackerTarget's free quota resets at 01:10 UTC, so a spent IP is not asked again until then (it was asked every hour and refused).

## 0.5.0 — 2026-12-10

- **Every refusal is recorded** in the cache database (`rate_limit_event`, kept 30 days): time, source, host, interface, public IP, kind (`http_429`, `quota`, `blocked`, `home_redirect`, `whois`, `pooler_full`, `connect_error`), status, the start of the message, and when that IP may ask again, with where that time came from.
- **Availability per host and public IP** (`availability`): written the moment a refusal arrives, read at start, so a crash or restart keeps every rest. Keyed by the public IP the source saw (the interface name when it is not known). Replaces 0.4.0's rests saved at shutdown.
- **Stated retry times are read** from `Retry-After` (seconds or a date), `X-RateLimit-Reset` / `RateLimit-Reset` (seconds or a Unix time), JSON fields (`retry_after`, `reset_at`, `resetTime`, ...) and text ("try again in 15 minutes", "retry after <time>"), at most a day ahead; otherwise the source's `rate_limit_cooldown`, else `outbound.default_cooldown`. WHOIS rate-limit replies too.
- `sourcecache limits [--hours N] [--events N]` lists hosts not accepting requests yet from some public IP, and recent refusals, in local time. `/stats` has `unavailable` and `refusals_24h`.

## 0.4.0 — 2026-12-10

- **403s and home-page redirects move the request to another public IP** for sources where they mean "this IP is blocked": per-source `rate_limit_status` (e.g. `[403]`) and `rate_limit_home_redirect`, with `rate_limit_cooldown`. On by default for the scraped and volunteer-run sources (grep.app, ip.thc.org, dnshistory, rapiddns, sitedossier); official APIs keep their 403s as answers. A 403 that comes back from every interface goes to the tool uncached, as before.
- **Rotation is measured**: `/stats` has a `rotation` section per upstream host: `refusals`, `rescued` (refused on one interface, answered on another), `refused_everywhere` and `all_resting` (not sent, every interface was resting).
- **Interface rests survive restarts**: they are saved in the cache database at shutdown and restored at start, so a site that blocked every interface for an hour is not asked again by the next process.
- **One User-Agent for every source**: a top-level `user_agent` replaces a missing or generic client User-Agent for every source (a source's own `user_agent` wins).
- Fix: when every interface was refused, the counters and log now say so (`refused on every interface tried`).

## 0.3.2 — 2026-12-10

- **Fix:** sourcecache refused to start when the public-IP echo service (`public_ip_check.url`) failed once for one interface, so a hiccup there at boot kept it down. Each interface is now asked up to three times; one that still cannot be checked is logged as a warning and sourcecache starts. Interfaces that share a public IP, or differ from a configured `public_ip`, still stop it (`enforce: true`). `sourcecache check-interfaces` still reports every problem.
- Live tests, after a night of runs every few minutes (147 runs, 37 with one failure each, none a sourcecache bug): crt.sh's web front end can serve an older copy of a search, so the database may hold newer certificates (only newer IDs may be extra); a connection error that moved to another interface no longer fails the stats check; a `serve` that exits early in the CLI test now shows its log instead of crashing the assertion.

## 0.3.1 — 2026-12-09

- **Quota messages move the request to another public IP**, like a 429. Some sources say "quota spent" in a normal 200 answer (HackerTarget: "API count exceeded"). New per-source `rate_limit_body` patterns rest that interface for that host (`rate_limit_cooldown`, 1h for HackerTarget's daily quota) and retry the request from the next interface. Only when every interface is resting does the tool get the quota message (never cached), as it would directly.
- Local test runner: runs back to back (2 minutes apart) instead of every 3 hours; sourcecache spreads the load and moves rate-limited requests to other public IPs.

## 0.3.0 — 2026-12-09

- **crt.sh from its database first, web API as fallback** (as domainfinder does). crt.sh's web front end often fails valid searches (HTML 404/502 pages, timeouts on organisation searches); its public PostgreSQL database (guest@crt.sh:5432/certwatch) answers the same searches. Requests whose web answer can be reproduced exactly are answered from the database with crt.sh's own SQL (from its `showSQL=Y` output: same row limit, order and columns, including `serial_number`) and formatted byte for byte like the web API: `?q=<domain>&output=json` and `?O=<organisation>&output=json`, each with optional `exclude=expired` and `deduplicate=Y`, and certificate downloads `?d=<id>`. A leading `%.` in `q` is searched as the plain domain, as crt.sh's front end does; other wildcards and every other request go to the web API. Any database failure sends that request to the web API; when crt.sh's connection pooler is full (`max_client_conn`) the query is retried once from another interface; three failures in a row pause the database for 10 minutes. Database connections go through the outbound interfaces like every other request, with a small built-in PostgreSQL client (libpq cannot choose its source interface). `crtsh_database: false` on the crtsh source turns it off. `/stats` shows `database` per source and a `crtsh_database` section (answers, fallback reasons, pause).
- Live tests: the database's answers compared with the web API's for the same searches and certificate; domainfinder runs as it normally does (its own crt.sh database connection first).
- Local test tooling (not in the repository): a live-test runner and a stall watchdog as systemd user services, like domainfinder's.

## 0.2.2 — 2026-12-09

- **Fix:** an uncached plain-HTTP site that cannot be reached is no longer answered with sourcecache's own `502 Bad Gateway`; the client's connection is closed, as a direct connection would fail. domainfinder counted the made-up 502 as a live website ("active (HTTP 502)" through the proxy, "resolves, no web response" directly). Failed HTTPS tunnels already behaved this way.
- Live tests: the real command line end to end (`init-ca`, `trust-bundle`, `check-interfaces`, `env`, `serve` as its own process, SIGTERM, hit counts kept); mailchecker through the proxy compared with a direct run. Tool comparisons require the same verdicts; scores and failed upstream lookups that differ between runs are reported, not failed. `SOURCECACHE_TEST_TOOLS=0` turns the comparisons off (their direct runs use the host's default route).

## 0.2.1 — 2026-12-09

First run across five VLAN subinterfaces (193-197, each NATed to its own public IP).

- **Fix (load balancing):** when several interfaces were equally free for a host, the first one listed always won. A host's first request therefore always left through the same interface, and with few requests per host the last interfaces carried little or nothing. Ties now go to the least-used interface overall.
- **Fix:** a redirect from a specific page to the same site's home page is no longer cached. dnshistory.org answers some clients this way instead of with data; it was kept for the source's 7-day TTL.
- Live tests: with interfaces configured, the test instance checks each interface's public IP at start and that a burst of requests to one host uses every interface.

## 0.2.0 — 2026-12-09

- **`sourcecache import-domainfinder PATH [--dry-run]`** seeds the cache from domainfinder's own cache file. Each HTTP answer goes through the checks a live fetch would: source validation, no credentials in the URL, the source's TTL counted from when domainfinder fetched it, and the TTL floor. Expired answers and answers older than what the cache holds are skipped. On the owner's PC this imports about 24,000 answers (mostly RDAP) from 616,000 entries. WHOIS answers are not imported: one of domainfinder's WHOIS paths keeps only the first read of a reply, so a stored reply may be truncated.
- **Fix:** crt.sh certificate downloads (`?d=<id>`, a PEM file) were never cached, because the source required every answer to be a JSON array. A new `crtsh` validator accepts certificates, requires a JSON array only for JSON answers, and refuses HTML error pages.
- The README no longer says `bind_device` needs `CAP_NET_RAW` (not since Linux 5.7). It explains how DHCP interfaces work without policy routing, with an example netplan file for VLAN subinterfaces (`docs/netplan-vlans.example.yaml`).
- Live tests: CMS, FCC ULS, SEC full-text search, HackerTarget, crt.sh certificate downloads; IRS 990 index and PUDL with `SOURCECACHE_TEST_LARGE=1`; domainfinder through the proxy compared with a direct run with `SOURCECACHE_TEST_DOMAINFINDER=1`.

## 0.1.1 — 2026-12-09

- **Fix:** a 404/410 with an HTML body from a source that validates JSON or RDAP is no longer cached as a "not found" answer. Live testing caught crt.sh intermittently answering a valid query with Apache's HTML 404 page; sourcecache stored it for the negative TTL (1h), so every tool would have been told "not found" for that query until it expired.

## 0.1.0 — 2026-12-09

- **Minimum TTL**: new `cache.min_ttl` (default `1d`) and per-source `min_ttl`. A TTL stated by the answer (Cache-Control/Expires, DNS record TTLs) can still shorten a lifetime, but not below this floor, and the floor never raises a lifetime above the source's `ttl`/`negative_ttl` or `cache.max_ttl`. Live testing found www.sec.gov sending `max-age=13` and query.wikidata.org `max-age=300`, which cut their 1d and 7d TTLs to seconds and minutes. Set `min_ttl: 0s` for the old behaviour.
- **Per-source `user_agent`**: replaces a missing or generic client User-Agent (curl, python-httpx, python-requests, …) on requests sent upstream; a tool's own descriptive User-Agent is kept. Live testing found query.wikidata.org answering 403 to python-httpx and curl through the proxy, and SEC requires a contact address. No User-Agent is built in: set it in your local configuration.

## 0.0.1 — 2026-12-09

First release.

- **Proxy listener** for `HTTPS_PROXY` / `HTTP_PROXY`. CONNECTs to cached hosts are decrypted with certificates from a private CA and answered by the cache. All other hosts are tunnelled untouched, or refused with `passthrough: reject`. Plain-HTTP sources (sitedossier) are cached too.
- **TLS listener** (`listen.tls`) for tools redirected with hostname overrides (/etc/hosts, Kubernetes hostAliases). The certificate comes from the client's SNI and the upstream from the Host header.
- **WHOIS listeners** (port 43): one per WHOIS server. Replies with rate-limit text count as a 429; "no match" replies are kept for the negative TTL. bgp.tools-style `begin`…`end` bulk queries are supported.
- **28 keyless sources** built in, covering every source the five tools use without an API key (see [SOURCES.md](SOURCES.md)). Requests that carry credentials (Authorization, Cookie, API-key headers, `key`/`token` query parameters) are forwarded but never cached.
- **Outbound load balancing** across a configured list of interfaces and sub-interfaces. Every interface carries traffic. Each upstream host gets per-interface concurrency and spacing limits. A 429 rests that interface for that host and moves the request to another one. Connection failures fail over too. A start-up check compares each interface's public IP and refuses duplicates. Optional `SO_BINDTODEVICE` binding and weights.
- **Hard expiry**: an answer lives for the shortest of the source's TTL, the TTL the answer states (Cache-Control/Expires, or DNS record TTLs for DNS over HTTPS) and `cache.max_ttl` (at most 30 days). Expired answers are never served and are pruned every `cache.prune_interval`.
- **Validation per source**: crt.sh HTML error pages, RDAP errors, HackerTarget quota messages, DoH SERVFAIL, 429s and 5xx answers are never stored. 404s (and Entra's 400 for unknown tenants) are kept for the negative TTL only.
- **Request coalescing**: identical requests in flight share one upstream fetch. A fetch finishes and is stored even after the tool that asked for it gives up.
- **DNS over HTTPS**: RFC 8484 POSTs are keyed on the query with the ID ignored, and each answer carries the asking client's ID. JSON API answers are cached too.
- **SQLite storage** in WAL mode with zlib-compressed bodies, behind a `Store` interface ready for a PostgreSQL 17 implementation.
- **Admin endpoint**: `/healthz`, `/stats` (hits, misses, upstream requests saved, per-interface counts, resting hosts), `/ca.pem`, `/purge`, `/prune`, with an optional bearer token.
- **CLI**: `serve`, `init-ca`, `trust-bundle`, `env`, `check-interfaces`, `sources`, `stats`, `prune`, `purge`.
- `start-venv.sh` creates and activates the virtual environment, as in the other tools.
