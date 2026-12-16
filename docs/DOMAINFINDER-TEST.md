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

---

# Part 2: domainfinder with no cache of its own

Run Dec 16, 2026, 10:22 to 11:36 AM EST, sourcecache 0.15.0.

The owner decided that sourcecache should be the one cache for the tools, so domainfinder can drop its own (sourcecache 0.11.0 to 0.15.0). This test ran domainfinder 1.9.25 plus branch `feature/one-cache` with `--no-cache`, so it kept nothing between or within runs. Five settings sent everything through sourcecache:
- source lookups and WHOIS
- crt.sh database searches (with domainfinder's 50,000-row limit)
- the candidates' web pages (the web port)
- DNS, and questions to particular nameservers

Before the run, sourcecache imported domainfinder's cache: 160,834 answers, including 124,980 web pages and redirect hops and 1,590 crt.sh database searches. The same 15 companies ran twice each.

## Results

| | Direct (`b12`) | Part 1, run 1 | Part 2, run 1 | Part 2, run 2 |
|---|---|---|---|---|
| domainfinder's own cache | full | empty | **none (`--no-cache`)** | **none** |
| Total time | 4,638 s | 4,640 s | **2,578 s (44% faster)** | **1,757 s (62% faster)** |
| Source lookups answered from sourcecache's cache | — | 57% | **77%** (4,803 of 6,263) | **81%** (5,102 of 6,286) |
| Web pages answered from sourcecache's cache | — | — | 74% (3,382 of 4,570) | 86% (3,943 of 4,585) |
| Owned domains | 788 | 1,381 | 1,438 | 1,439 |
| Owned domains lost against direct | — | 40 | **0** | **0** |
| Owned domains gained against direct | — | 633 | 650 | 651 |

All 30 runs exited 0.

## Findings

**Speed.** With no cache of its own, domainfinder was 44% faster than the direct batch on the first run and 62% faster on the second. The direct batch had a full cache of its own.

**No losses.** In part 1, all 40 losses came from crt.sh's database failing. In part 2, crt.sh's database answered 79 searches through sourcecache on the first run. When it failed, an earlier stored answer stood in 11 times, and the web API was the fallback once, so nothing was lost.

**Gains, all with strong evidence:**
- **labcorp.com +472, hilton.com +159, ssa.gov +1:** HackerTarget asked live, as in part 1.
- **hilton.com, 14 more than part 1:** the Hilton Grand Vacations cluster (hgv.com, elaralasvegas.com, elararesort.com and others), found through names on Hilton's certificates. These domains redirect to Hilton's sites, use Hilton's DNS, and have certificates issued to Hilton Grand Vacations Inc. The direct batch had rejected hgv.com.
- **netflix.com +2 (kaijubox.com, nflximg.net), nucor.com +1 (djjbrokerage.com):** moved from review to owned, because crt.sh's organization search answered and showed current certificates issued to Netflix and Nucor Corporation.
- **republicservices.com +1 (republicservices.digital):** a WHOIS answer through sourcecache showed a technical contact email at republicservices.com.

**Web pages.** 569 page requests on the first run reached a site that did not answer, and domainfinder counted each as no answer. Most were candidate domains whose names no longer resolve. sourcecache 0.15.1 now asks those once instead of from two addresses. No page needed a stand-in copy in this test.

## Conclusion

domainfinder can drop its own cache. With sourcecache as the only cache, results were the same or better on every company, nothing was lost, and runs were 44 to 62% faster than the direct batch. Those were domainfinder's three main uses of its own cache:
- fallback answers when a source fails
- crt.sh answers kept across runs
- copies of pages

HackerTarget's cache-only mode for re-runs now asks sourcecache with `only-if-cached`.
