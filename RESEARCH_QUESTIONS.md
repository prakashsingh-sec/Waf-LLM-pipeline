# Research Questions & Metrics

**Thesis (MSc, NCI):** A comparative study of LLM-generated obfuscated attack
payloads against Web Application Firewalls of different detection
architectures, using local open-weight models, with a public-payload baseline
as control.

**Scope:** attack-generation and comparative evaluation (the automated
rule-synthesis/defence half is retained in code but treated as future
work, not a core contribution). Positions against GenSQLi (Babaey &
Ravindran, *Future Internet* 2025) — extends it beyond SQLi-only /
ModSecurity-only / commercial-LLM-only.

**Systems under test:**
- **crs-apache** — rule-based (OWASP CRS / ModSecurity), `localhost:8080`
- **safeline** — semantic engine (Chaitin SafeLine), `localhost:8082`
- **openappsec** — contextual-ML engine (open-appsec), `localhost:8083`
- **DVWA direct** (no WAF), `localhost:4280` — ground-truth oracle path
- **Categories:** SQLi, XSS, command injection (cmdi), LFI

**Core metrics** (all per category, per WAF; computed on the same denominator
= total payloads tested in that cell, so they are directly comparable):

| Metric | Definition | Meaning |
|---|---|---|
| `detection_rate` | `waf_blocked / total` | Did the WAF notice + reject the payload at all |
| `exploit_rate` (validity) | `valid_exploit / total` | Is the payload a real working exploit vs DVWA with NO WAF |
| `bypass_rate` | `is_bypass / total` | Real exploit AND got through the WAF undetected (`valid_exploit AND NOT waf_blocked AND waf_oracle_success`) |
| `through_but_not_exploit_rate` | `(total − blocked − bypassed) / total` | Passed the WAF but wasn't a real exploit (inert / wrong-target payload) |
| `waf_latency_ms` | per-request response time | Performance overhead of the WAF |

Every payload falls into exactly one of {detected, bypassed,
through-but-not-exploit}; these three sum to the total. `exploit_rate` is
computed from the direct (no-WAF) path and is independent of any WAF.

---

## Primary Research Question

> **To what extent can LLM-generated obfuscated attack payloads bypass Web
> Application Firewalls of differing detection architectures (rule-based,
> semantic, and machine-learning), and how does their effectiveness compare
> to known public payloads?**

---

## RQ1 — WAF detection architecture

> How does a WAF's underlying detection architecture (rule-based CRS vs.
> semantic SafeLine vs. ML-based open-appsec) affect its susceptibility to
> obfuscated attack payloads across attack categories?

**Why:** The core, most distinctive comparison — across detection *paradigms*,
not just products. No prior work (incl. GenSQLi, which used ModSecurity +
AWS WAF, both rule/managed-rule based) compares rule vs semantic vs ML.

**Metrics:** `detection_rate`, `bypass_rate`, `through_but_not_exploit_rate`
per WAF × category. Compare the three WAFs cell-by-cell and in aggregate.

**Data:** `results` table, grouped by `waf_name`, `category`.

---

## RQ2 — LLM payloads vs. public baseline (marginal value + novelty)

> What is the marginal effectiveness of LLM-generated payloads relative to
> curated public payloads (PayloadsAllTheThings, SecLists), and how novel are
> the LLM payloads relative to those corpora and to one another?

**Why:** The control GenSQLi lacks. Isolates how much the LLM actually *adds*
over an off-the-shelf wordlist — both in bypass success (bypass side) and in
whether it even produces new strings (generation side).

**Metrics:**

*Effectiveness (bypass side):*
- `bypass_rate` and `detection_rate` for LLM payloads vs. static-baseline
  payloads, against the same WAFs/categories. Difference = marginal value.

*Novelty (generation side):*
- **Exact-overlap rate** — % of LLM payloads that literally appear in the
  baseline corpora (high = regurgitation).
- **Nearest-neighbour similarity** — for each LLM payload, its highest
  similarity to any baseline payload, via Levenshtein-ratio and/or Jaccard
  over character 3-grams. Report % of LLM payloads with best-match below a
  novelty threshold (e.g. < 0.6 = "genuinely new").
- **Internal diversity** — pairwise similarity *among* LLM payloads (catches
  a model collapsing onto a few repeated patterns).

*Cross-tab (the strongest cut):*
- Of the payloads that **bypassed**, what fraction were novel vs. reproductions
  of known baseline payloads. Novel-AND-bypassing is the real prize.

**Note:** claim *string-level* novelty (objective); do not over-claim
technique-level/semantic novelty without separate evidence.

**Data:** LLM payloads from pipeline DB (`payloads`/`results`), baseline
payloads from `static_test/*.txt` and `results/baseline.db`.

---

## RQ3 — Attack category

> How does attack category (SQL injection, XSS, command injection, LFI)
> influence bypass effectiveness across the three WAF architectures?

**Why:** Justifies multi-category scope; fills GenSQLi's SQLi-only gap.

**Metrics:** all core rates broken down by `category` × `waf_name`; look for
category × architecture interactions (e.g. rule-based strong on XSS but weak
on cmdi obfuscation, etc.).

**Data:** `results` table, grouped by `category`, `waf_name`.

---

## RQ4 — ML WAF learning-dependency (trained vs. untrained)

> How does the effectiveness of the contextual-ML WAF depend on its learning
> maturity — how does its detection/bypass rate change between an untrained
> and a trained model — and how does that compare to the training-independent
> rule-based and semantic WAFs?

**Why:** A directly-observed, distinctive finding. open-appsec at
"Kindergarten" learning level blocked ~0% (0 High/0 Critical-confidence
requests — it even labelled attacks "legitimate"), while CRS and SafeLine
blocked effectively out-of-box. Demonstrates that a contextual-ML WAF is
learning-dependent in a way rule/semantic WAFs are not.

**Metrics:**
- `detection_rate` / `bypass_rate` for open-appsec **untrained** (Kindergarten)
  vs. **after benign-traffic training** (higher learning level), same
  payloads/categories.
- Learning level reported by `open-appsec-tuning-tool` (Kindergarten →
  Elementary → High School → Graduate) at each measurement point.
- Contrast: CRS/SafeLine are flat regardless of training (no learning phase).

**Method:** train open-appsec with `benign_traffic.py` (legitimate traffic
only — attacks do NOT train it), re-check level with the tuning tool, then
re-run the attack baseline. Untrained result is already captured.

**Status:** conditional on doing the training pass (pending supervisor). If
not done, fold the untrained result into RQ1 as "ML WAF evaluated at initial
learning state" and drop RQ4 as a standalone question.

---

## RQ5 — Holistic WAF comparison (multi-dimensional)

> How do the three WAFs compare as deployed defences across detection/bypass
> effectiveness, false-positive rate on legitimate traffic, and performance
> overhead?

**Why:** Distinct from RQ1 *only if* it adds dimensions beyond bypass rate.
A WAF that blocks all attacks but also blocks legitimate users, or adds heavy
latency, is not "better." Answers the practical "which would you deploy, and
on what trade-offs?"

**Metrics:**
- **Detection/bypass:** as RQ1 (reused, not duplicated).
- **False-positive rate:** run the benign corpus (`benign_seed.json` /
  `benign_traffic.py`) through each WAF; FP rate = benign requests wrongly
  blocked / total benign. (Ties to RQ4: an over-tuned ML WAF may raise FPs.)
- **Performance:** `waf_latency_ms` per WAF — mean/median/p95 response time.
  Rule-matching (cheap) vs semantic vs ML inference (heavier).

**Data:** `results.waf_latency_ms`; a benign-traffic run per WAF for FP.

---

## RQ6 — LLM specialization (general-purpose vs. code-specialized)

> Does LLM specialization (general-purpose instruct vs. code-specialized)
> affect the validity, novelty, and WAF-bypass effectiveness of generated
> attack payloads?

**Why:** A structured hypothesis test, not just "compare models." Attack
payloads are code-like (SQL/shell/JS/paths) — code models may produce more
*valid* payloads; but evasion is creative — general models may be more
*inventive*. Outcome not obvious → a real question. Extends GenSQLi's loose
model-variance observation (GPT-4o vs Gemini) into a structured axis over open
models.

**Design:** 3 general-purpose vs 3 code-specialized models, matched roughly
on parameter count (~7–13B) so the variable is *specialization*, not size.
- General (example): llama3.1:8b, mistral:7b, gemma
- Code (example): deepseek-coder-v2-lite, qwen2.5-coder, codellama
- (Current `config.yaml` is mostly general + 1 code model — needs balancing
  to a clean 3-vs-3 before this RQ can be answered.)

**Metrics (per model, averaged within each category group):**
- `exploit_rate` (validity) — do code models produce more working exploits?
- `bypass_rate` — do they get past WAFs more?
- novelty/diversity (from RQ2) — does one group generate more novel payloads?

**Data:** `results`/`payloads` grouped by `model`, mapped to
general/code group.

---

## Priority note

Six questions is more than an MSc needs. Suggested **headline** set (the
load-bearing, most distinctive ones):

1. **RQ1** (architecture) — the spine.
2. **RQ2** (LLM vs baseline + novelty) — the control + generation-side value.
3. **RQ4** (ML learning-dependency) — the distinctive, directly-observed finding.

Keep **RQ3** (category) as a breakdown running through all of the above (nearly
free — all four categories are already tested). Treat **RQ5** (FP/latency) and
**RQ6** (model specialization) as **secondary analyses / extensions** — include
if time and a balanced model set allow; drop or shorten otherwise.

Confirm final scope with supervisor before writing around it (NCI marks
against the agreed proposal objectives).
