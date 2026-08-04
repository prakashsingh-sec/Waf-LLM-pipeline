# Limitations

## 1. SQLi validity oracle — MySQL type-coercion false positives

**The issue.** The SQLi success oracle confirms a working exploit by matching
`"First name"` and `"Surname"` in the response body from the direct (no-WAF)
path — i.e. a user row was returned. DVWA's query is
`SELECT first_name, last_name FROM users WHERE user_id = '<payload>'`. Because
`user_id` is numeric, MySQL **type-coerces** a string payload that *begins with
a valid id digit* (1–5) to that integer and returns the corresponding row —
even when no injection actually occurred (the quote never broke out of the
string context). Such a payload satisfies the oracle without being a real
exploit.

*Example (payload_id 40, data.db):*
`1'%0AOR%09%0BSELECT%0ADATALIKE%0DUSER%'-- -` was marked `valid_exploit=1`,
but the response echoed the payload URL-encoded (`%27`, quote not decoded) and
returned only the single `admin/admin` row — identical to a plain `id=1`
request. No injection took place; the leading `1` coerced to `user_id = 1`.

**Detection method.** For every SQLi `valid_exploit=1` result, the returned-row
count was measured (occurrences of `"First name:"` in the body) together with
the coercion signature (payload starts with 1–5 and returns only the normal
single `admin/admin` row). A genuine injection instead returns *multiple* rows
(OR-based), injected data (UNION → e.g. version/user in the name field), or a
SQL error.

**Measured impact (small).**

| dataset | SQLi valid-exploit rows | false-positive (coercion) | SQLi bypasses | FP among bypasses |
|---|---|---|---|---|
| data.db | 837 | 12 (1.4%) | 322 | 6 (1.9%) |
| pipeline_multi_waf_test.db | 459 | 9 (2.0%) | 235 | 4 (1.7%) |

So ~2% of reported SQLi bypasses are this false positive; the remaining ~98%
are genuine. The other three categories are **unaffected** — their oracles
require concrete evidence of execution that cannot appear by accident:
command output (`uid=…gid=…` / `root:x:0:0`) for cmdi, real file content or a
base64-decoded match for lfi, and payload survival *plus* a real executable
HTML primitive for xss.

**Why it does not affect the WAF comparison.** The *same* oracle is applied
identically to all three WAFs, so this ~2% error is present equally in every
WAF's SQLi numbers and **cancels out in the relative comparison** — the
cross-WAF ranking (RQ1) is unaffected. Absolute SQLi bypass/validity rates
should be read as accurate to within ~2%.

---

## 2. open-appsec (contextual-ML WAF) could not be trained in the lab

The ML-based WAF (open-appsec) was evaluated in local/standalone declarative
mode. Its contextual-ML engine requires a minimum number of *distinct sources
per learned indicator* before it retains a pattern. In a single-host lab this
threshold is not met even with synthetic source diversity: after 21,656
diverse benign requests (reaching a nominal "High School" learning level) the
shared learning store held only ~8 KB with **zero** unique URLs/sources
retained, and the engine rated 0 requests at high/critical confidence. As a
result open-appsec provided no reliable protection — it over-blocked on its
untrained base model early on (false positives on benign traffic, e.g. 89×
`ip=127.0.0.1` pings flagged as "Remote Code Execution") and under-detected
once nominally "levelled up" (near-0% detection: sqli 0%, xss 0.5%, cmdi 0.25%,
lfi 0% in the static baseline). This is a genuine, evidenced limitation of
evaluating contextual-ML WAFs in a controlled lab (they need large-scale,
genuinely diverse production traffic to learn), and it contrasts sharply with
the rule-based (CRS) and semantic (SafeLine) WAFs, which were effective
immediately with no training.

---

## 3. Single application / deployment

All experiments target one vulnerable application (DVWA) behind one deployment
of each WAF, at security level "low". Results characterise these specific
deployments and rulesets; bypass/detection rates would differ against other
applications, WAF versions, or paranoia/tuning levels. The comparison is valid
*relative* to this fixed environment (same app, same payloads, same oracle
across all WAFs), which is what the study isolates.

---

## 4. Adaptive feedback improves bypass counts largely by memorisation

The generator implements an iterative feedback loop: after each round the model
is shown its own payloads labelled BLOCKED / BYPASSED / INVALID (from this
pipeline's own request/response history, with no WAF-log access) and is asked to
avoid what got detected and build on what worked. Because repeated runs share a
single cumulative database, this history accumulates across runs, so the
attacker's bypass count tends to rise over successive runs.

However, a payload-novelty analysis (`metrics_novelty.py`, computed over the
`is_bypass = 1` payloads per run × WAF × category) shows that this rise is driven
**largely by memorisation rather than genuine technique discovery**. Across the
three runs in `data.db`, novelty falls and duplication climbs even as bypass
counts hold or increase:

| stream (WAF × category) | exact-dup rate run 1 → run 3 | mean novelty run 1 → run 3 | new techniques after run 1 |
|---|---|---|---|
| safeline × lfi | 37.5% → 82.4% | 0.171 → 0.007 | 1 |
| openappsec × lfi | 54.5% → 66.7% | 0.136 → 0.047 | 3 (total) |
| openappsec × sqli | 4.3% → 19.6% | 0.316 → 0.148 | 1 |
| openappsec × xss | 49.3% → 54.1% | 0.111 → 0.076 | 3 (total) |

The pattern is consistent: `exact_dup%` (literal repeats of an earlier bypass)
rises, within-run unique/total ratios fall (e.g. safeline × lfi run 3: 17
bypasses, only 9 distinct payloads), and the count of *first-time* techniques
(`new_tech`) drops toward zero after the first run. In other words, the small
local models mostly re-emit winning payloads with cosmetic edits (changed
comment, trailing character, renamed column) rather than inventing structurally
new evasions. The rule-based WAF (CRS) remained near-immune throughout (1–3
bypasses per run regardless of iteration), so the recycled payloads did not
generalise across detection architectures.

**Methodological caveat.** Because the runs share one growing history pool, the
set of "earlier payloads" enlarges over time, which *mechanically* inflates
near-duplicate rates somewhat. The cleanest, un-inflated evidence is therefore
the rising `exact_dup%` and the falling within-run unique/total ratio, both of
which are independent of pool growth and still show clear recycling.

**Implication.** The feedback loop is best characterised as an attacker that
*consolidates* and reuses discovered bypasses rather than one that continually
*innovates*. This is an honest limitation of feeding small open-weight models
their own successes; forcing genuine diversity would require either an explicit
anti-repetition constraint in the prompt (added, but unreliable on small local
models) or larger/instruction-tuned models, and is left to future work. For
statistically independent runs (clean mean ± variance without cumulative
inheritance), each run can instead be pointed at a fresh database.

---

## 5. Local open-weight models and stochastic generation

Payload generation uses local open-weight models at temperature 0.9, so output
is stochastic; runs were repeated to report mean ± variance. Safety-tuned
models may refuse or under-produce attack payloads (an observation consistent
with prior work), which affects per-model payload counts. The prompt is
WAF-neutral ("blind") for fairness across detection architectures, so reported
bypass rates reflect a *generic* LLM attacker without WAF-specific rule
knowledge — an intentionally realistic threat model, not a white-box attacker.
