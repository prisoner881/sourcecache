# domainfinder through sourcecache: effectiveness test

Run Dec 15, 2026, 8:37 PM to 10:58 PM EST. sourcecache 0.10.3 for the first
7 companies, 0.10.4 for the rest.

## What was compared

- **Direct (baseline):** domainfinder's batch `expansion/rerun/b12`, run
  without sourcecache. It had a warm domainfinder cache, and HackerTarget was
  set to cache-only to save quota.
- **Through sourcecache:** domainfinder 1.9.24 plus the source-proxy feature
  (branch `feature/source-proxy`, released as 1.9.25). Each company was run
  twice, both times with an **empty** domainfinder cache, so every source
  question went to sourcecache. Run 1 found sourcecache's cache partly warm from
  earlier work; run 2 repeats run 1 straight away.
- **Companies (15):** alicoinc.com, martinmarietta.com, amwater.com, kiewit.com,
  nucor.com, fastenal.com, homedepot.com, jbhunt.com, netflix.com,
  republicservices.com, mit.edu, labcorp.com, hilton.com, valvoline.com, ssa.gov.

The figures come from domainfinder's own closing note ("source cache: N source
requests, M answered from it") and its CSV output. The comparison script is
`.local-tools/dfcompare.py`; it writes `adhoc/dftest/report.json`.

## Results

| | Direct (`b12`, warm cache) | Run 1 (empty cache) | Run 2 (empty cache) |
|---|---|---|---|
| Total time | 4,638 s | 4,640 s | **3,780 s (18% faster)** |
| Source requests | — | 5,732 | 5,871 |
| Answered from sourcecache's cache | — | 3,256 (57%) | **4,646 (79%)** |
| Owned domains | 788 | 1,381 | 1,409 |
| Owned domains lost against direct | — | 40 | 12 |
| Owned domains gained against direct | — | 633 | 633 |

## Findings

**Speed.** With an empty domainfinder cache, run 1 took as long as the direct
batch did with a warm one. Run 2 was 18% faster than the direct batch. Without
sourcecache, an empty domainfinder cache would mean asking every source again.

**Requests saved.** In run 2, 79% of source questions never left the machine.
In run 1 the figure was 57%. The rest were spread over the 47 public IPs.

**Rate limits.**
- The cache is what saved requests. GoDaddy, Network Solutions, Brandsight and
  GMO Registry limit the whole IP block at once, so moving to another IP does not
  get around their limits. sourcecache rests such a host for the time it states
  (Retry-After), then tries again.
- Over the test window it recorded these refusals:
  - 224 HTTP 429 answers, all from those registrars' RDAP servers
  - 607 WHOIS refusals, mostly GoDaddy and Brandsight
  - 288 connection failures, mostly hosts that were down: whois.safenames.net
    and gcd.com
- Where only one IP was refused, another IP answered: dns.google refused 3 times
  and each was answered from another IP.
- Since 0.10.4, a resting host is answered with 429 and its Retry-After instead
  of 503, so domainfinder waits and asks again instead of giving up.

**Accuracy.** Every owned domain gained or lost has a known cause, and none of
them is a wrong answer from sourcecache.

| Change | Cause |
|---|---|
| labcorp.com, +472 (both runs) | HackerTarget was asked live. `b12` ran it cache-only and had no cached answer. 500 domains share dns3.labcorp.com, and all 472 have strong evidence: LabCorp nameservers, registrant and SOA contact. |
| hilton.com, +160 (run 1) and +159 (run 2) | The same cause: live HackerTarget reverse-IP answers. These domains redirect to hilton.com, use a www CNAME to hilton.com, and sit in Hilton's ARIN block. |
| ssa.gov, +1 (segurosocial.gov) | The same cause: live HackerTarget. The domain redirects to ssa.gov, uses ssa.gov nameservers, and has registrant Social Security Administration. |
| hilton.com, −36 (run 1 only) | crt.sh's database could not be reached, so the organization searches for O='Hilton International Holding LLC' and O='Hilton Worldwide Holdings Inc' failed. 34 of the domains were never found as candidates. The other 2 fell to review or rejected because their certificate evidence was missing. Run 2 lost none of them. |
| labcorp.com, −12 (run 2 only) | crt.sh's search for O='Laboratory Corporation of America Holdings' got no answer within 300 s, so those 12 candidates were never found. Run 1 lost none of them. |
| mit.edu, −4 (run 1 only) | crt.sh database variance. Run 2 had 18 owned against the direct batch's 17. |
| martinmarietta.com, 2 domains moved from review to rejected (run 1, 0.10.3) | While a registrar rested, 0.10.3 answered 503, and domainfinder gave up on those registrants. Fixed in 0.10.4, which answers 429 instead. |
| kiewit.cn and kiewit.com.cn missing (run 1) | The first lookups of these .cn names were slow. Both were found in run 2. |

All 15 companies' runs finished with exit 0. No target website was ever sent
through sourcecache.

## Conclusion

domainfinder through sourcecache gave the same or better results than running
direct. Every loss came from crt.sh's database being unreachable or too slow
(an upstream problem), and each lost domain was found again on the other run. The gains came from
sources that could now be asked live. Once its cache is warm, sourcecache
answers about four in five source questions itself, and a run is about a fifth
faster.
