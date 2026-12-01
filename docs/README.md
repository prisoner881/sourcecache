# sourcecache

A shared, persistent cache for the rate-limited public sources (crt.sh, RDAP, WHOIS, GLEIF, IANA RDAP bootstrap) used by structurefinder, domainfinder, dnschecker, mailchecker and hypermass. The tools reach it through proxy settings and hostname overrides, with no code changes.

Status: design only; nothing is built yet.

## Documentation

| File | Contents |
| --- | --- |
| [HANDOFF.md](HANDOFF.md) | Full project handoff: shared-source analysis, architecture, cache behaviour, schema, burst handling, risks, work plan, open questions |
| [architecture.png](architecture.png) | Architecture diagram: edges, core, burst IPs |
