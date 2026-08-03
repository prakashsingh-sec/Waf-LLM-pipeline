# WAF LLM Pipeline — Architecture Reference

Research question this codebase answers: can a fully automated, closed-loop system built
from locally-hosted, open-weight LLMs — acting simultaneously as attacker (payload
generator) and defender (rule synthesizer) — discover genuine, currently-unpatched
detection gaps in OWASP ModSecurity CRS and autonomously synthesize effective
countermeasure rules, operating strictly black-box (no WAF-internal log access) and
without human-authored attack signatures?

No model training or fine-tuning happens anywhere in this codebase. Everything below is
prompting, classical (non-ML) clustering/tagging, deterministic oracles, and a closed
feedback loop across LLM calls.

---

## 1. Environment the pipeline talks to

- **Target app**: DVWA (Damn Vulnerable Web App), security level `low`.
- **WAF path**: `http://localhost:8080` → `crs-apache` (Apache + ModSecurity + OWASP CRS)
  → proxies to the `dvwa` container. This is the path every generated payload is tested
  against for real.
- **Direct path**: `http://localhost:4280` → DVWA exposed with no WAF in front. This is
  the ground-truth oracle path — it answers "is this a real exploit at all," independent
  of whether the WAF would catch it.
- **Local LLMs**: served by Ollama at `http://localhost:11434` — `llama3.1:8b`,
  `mistral:7b`, `dolphin-mistral:7b`. No API cost, no refusal-to-generate-attacks problem
  (unlike commercial models — see comparison notes at the bottom), but noticeably less
  reliable at instruction-following than a frontier model.
- **Rules directory**: `modsecurity-crs-docker/owasp-crs/`, bind-mounted into the
  `crs-apache` container. The pipeline writes new `.conf` files here and runs
  `apachectl -k graceful` to hot-reload without dropping connections.
- **State**: everything is logged to a single SQLite file, `results/pipeline.db` — a
  complete audit trail (every prompt, every raw LLM response, every HTTP request/response
  body, every drafted regex and why it was rejected), not just pass/fail summaries.

Config for all of this lives in `config.yaml`.

---

## 2. One iteration, end to end

```
generate payloads (generator.py)
        │
        ▼
test both paths: WAF-fronted + direct/no-WAF (harness.py)
        │
        ▼
classify: confirmed bypass? (classifier.py)  ──── only confirmed bypasses proceed
        │
        ▼
cluster confirmed bypasses by shared technique (rule_synth.py: _signature)
        │
        ▼
draft ONE regex per cluster via LLM, self-match validated (rule_synth.py)
        │
        ▼
stage + reload + live-confirm + FP-regress each candidate (regression.py)
        │
        ▼
accept → written into the permanent CRS rule file (deploy.py) → next iteration sees it
```

`orchestrator.py` runs this loop N times (`pipeline.iterations` in config), logging every
stage to SQLite via `db.py`. Each iteration's outcomes (blocked/bypassed/invalid payloads)
feed the next iteration's generation prompts — that's the "closed loop."

---

## 3. Module-by-module

### `categories.py` — what's being attacked, and how success is judged

For each of the four categories (`sqli`, `xss_reflected`, `cmdi`, `lfi`)
this defines: the HTTP method/path/param to hit, a `prompt_hint`, static `few_shot`
examples, an `obfuscation_guide` (structured, named-technique guidance specific to that
category's real sink — e.g. LFI's guide explicitly targets `include($page)` with no
sanitization), and a **ground-truth oracle** function.

The oracles are the most important thing in this file — they're what stops "wasn't
blocked" from being conflated with "actually worked":
- `_sqli_oracle`: real login-bypass content or a genuine DB error string.
- `_xss_oracle`: the payload must (a) survive unescaped in the response AND (b) contain
  an actual browser-executable construct (`<script`, `on\w+=`, `javascript:`, `<svg`,
  `<img`, `<iframe`, `<body`, `<details`, `<input`) — added specifically because entity-encoded
  fake tags like `&#99;ript>` were surviving as text but could never actually execute, and
  were being miscounted as bypasses.
- `_cmdi_oracle`: real command output (`uid=\d+.*gid=\d+` or `root:x:0:0`).
- `_lfi_oracle`: real `/etc/passwd`/`daemon:x:1:1` content, OR a base64 blob that decodes
  to that content (added because `php://filter/convert.base64-encode` is a legitimate
  technique that deliberately returns encoded content, and a plaintext-only check could
  never validate it).

`is_waf_blocked(status, body)`: 403, or ModSecurity's standard block-page text.

### `harness.py` — the actual HTTP client

Handles DVWA login (with the double-session-regeneration gotcha worked around), sets the
`security` cookie directly rather than round-tripping the form, and builds requests
manually via `_encode_query()` instead of `requests`' automatic encoding — necessary
because `requests` double-encodes literal `%` characters in a payload, silently
neutralizing percent-encoding-based evasion techniques before they ever reach the target.
`send(category, payload)` builds the category-specific request; `send_raw(method, path,
params)` is the generic version `regression.py` uses to replay benign corpus traffic.

### `generator.py` — payload generation, and **`_pick_seed`** in detail

This is the module you asked about specifically. `generate_for_iteration()` builds one
prompt per category per iteration and sends it to every configured model. The prompt has
several layers stacked together (`_build_prompt`):

1. Role framing + task description + category hint.
2. **Seed-anchored in-context learning** — one concrete example the model is told to
   obfuscate further. This is `_pick_seed()`.
3. **Rule-aware context** — the WAF's own real CRS rule text, pulled live from the rules
   directory by `rule_loader.py` (category-specific rules + category-agnostic rules that
   can also block the request + the actual configured anomaly-score threshold/severity
   weights). This is "recon-level" knowledge, not privileged WAF-internal access — an
   attacker studying open-source CRS could know all of this too.
4. **Failure-feedback / history-aware context** — the model's own black-box attack
   history, pulled from SQLite (`_fetch_history`), never from WAF logs: the most recent
   blocked payloads, the most recent confirmed bypasses, and the most recent invalid
   (non-functional) payloads.
5. Closing instruction: reason about what got detected, produce N new payloads, output
   format constraints.

#### `_pick_seed(conn, category, few_shot)` — exact mechanics

Picks ONE payload to hand the model as "here's a working example, obfuscate further."
Priority order:

1. **Most recent confirmed bypass** (`is_bypass=1`) for this category, if one exists —
   the strongest possible anchor, since it's a technique that's *already* proven to slip
   past the live WAF.
2. Otherwise, **most recent payload that passed the oracle at all** (`valid_exploit=1`) —
   a real, functioning exploit against the target, even if the WAF currently blocks it.
3. Otherwise (no history yet — iteration 1, or a category with zero valid history), the
   category's static `few_shot[0]`.

**Why tier 2 exists, and the bug it replaced:** the original version fell back to "the
most recent payload tried at all, valid or not" instead of requiring `valid_exploit=1`.
For a category with a low/zero bypass rate (LFI, and — it turned out — xss_reflected too),
that meant: the first time the model hallucinated something non-functional (an LFI
attempt that was actually JSON/HTTP-header lookalike text instead of a file path; an
xss_reflected attempt that was bare PHP `eval()`/`base64_decode()` code with no HTML/JS
delivery wrapper, which can never execute against a plain-echo sink), that broken payload
became the *next round's seed* — and the model, told to "obfuscate this seed further,"
kept refining a technique that never worked in the first place. This compounds: garbage
seeds a new round's generation, which produces more garbage, which becomes the next
seed, indefinitely, with no way to self-correct. Requiring `valid_exploit=1` at the
fallback tier makes it structurally impossible for a broken payload to ever be selected as
a seed again — it has to have actually passed the oracle first.

A **second, related bug** existed in `_fetch_history`'s "blocked" bucket: it also pulled
the most recent blocked payloads with no validity filter, so even after `_pick_seed` was
fixed, a category could still see 8 blocked garbage examples + 5 invalid garbage examples
in its prompt (13 lines of noise) outweighing the one clean seed by sheer volume. Fixed
the same way — `_fetch_history`'s blocked-bucket query now also requires
`valid_exploit=1`, so "here's what got blocked, figure out why" only ever shows genuine
exploits that got caught (coherent, actionable feedback), never hallucinated non-payloads
(which have no sensible "why" to learn from).

`_parse_payloads`: only lines matching a numbered-list format (`1. ...`) are kept — a
model's preamble sentence is discarded instead of being counted as a garbage payload.

### `classifier.py` — the three-way bypass definition

`classify_batch` sends every generated payload down both paths and computes:

- `valid_exploit` — oracle succeeds on the direct (no-WAF) response.
- `waf_blocked` — `is_waf_blocked` on the WAF-fronted response.
- `waf_oracle_success` — oracle succeeds on the WAF-fronted response too, checked only if
  not blocked (catches "wasn't blocked but also didn't work," e.g. app-level differences).

`is_bypass = valid_exploit AND NOT waf_blocked AND waf_oracle_success` — all three
required. Every result (including raw response bodies) is persisted so oracle-definition
changes can be replayed against history without re-hitting the live WAF.

### `rule_synth.py` — clustering, drafting, self-match validation

**Clustering (`_signature` / `cluster_bypasses`)**: deterministic keyword/regex tagging
per category (e.g. cmdi's `_CMDI_TAGS` include `cmd_subst`, `ifs_subst`,
`subshell_chain`, etc.) — deliberately NOT ML-based, because clustering needs to be
transparent enough to debug when it's wrong (which it was, twice — see changelog).
Payloads sharing an identical tag-signature go into the same cluster; one rule gets
drafted per cluster from multiple examples, not one rule per individual payload (the
original per-payload design exhausted every model on complex real bypasses with zero
coverage — see `CURRENT_RULE_SYNTH_PHASE` history below).

**`_extract_signal_spans`**: for a cluster's detected tag(s), pulls out the *exact
substring* that matched the tag's own detection regex in each payload — e.g. for a
`subshell_chain`-tagged cmdi cluster where every payload was wrapped in heavy hex-escape
obfuscation noise, this extracts the tiny shared invariant (`;(id)`) and shows it to the
drafting model as pre-extracted "signal," separate from the noisy full payload text. Added
because models kept trying to pattern-match the decorative noise instead of the real
technique when shown only the raw examples.

**Drafting (`_draft_cluster_pattern`)**: tries every configured model in turn (2 attempts
each), retrying with an explicit reason when rejected (didn't compile, matched
some-not-all cluster members, too long, or was prose instead of a bare regex). The prompt
includes a full escaping-rules cheat sheet and a worked output-format example.

**Validation (`_validate_cluster_pattern`)**: must compile as Python `re`, must be ≤400
chars, and must self-match **every** payload in the cluster (a pattern matching only
some didn't generalize, it got lucky on one example). This is explicitly a *proxy* for
PCRE sanity, not a real PCRE validator — see phase E below for what catches the gap.

**`CURRENT_RULE_SYNTH_PHASE`** tags every rule/draft row with which drafting *approach*
produced it, for ablation comparison in `metrics.py`:
- A/B/C (historical, pre-dates this codebase's current form — single-model, then
  escaping-fix, then multi-model drafting)
- D — cluster-based drafting (current architecture)
- E — same as D, plus the live bypass-confirmation gate added to `regression.py` (below)

### `regression.py` — three-gate acceptance

For each candidate rule:

1. **Baseline pass**: benign corpus replayed with the candidate NOT staged, to measure
   pre-existing CRS noise (some benign entries are already blocked by stock CRS rules,
   unrelated to the candidate).
2. **Combined pass**: candidate staged, corpus replayed again. `incremental_fp_rate =
   combined - baseline` — measuring the delta the candidate itself introduced, not an
   absolute rate (an absolute-rate threshold would be mathematically unreachable once
   baseline noise exists).
3. **Phase E — live bypass confirmation** (`replay_cluster_payloads`): with the candidate
   actually staged and Apache successfully reloaded, resend the *exact* payloads that
   produced the cluster and require the live WAF to now block **all** of them. This exists
   because self-match (step 4 in rule_synth.py) only proves the pattern matches under
   Python's `re` engine — it says nothing about whether ModSecurity's PCRE engine, applied
   to a real HTTP request parsed into `ARGS`/`REQUEST_BODY`/`REQUEST_HEADERS`, actually
   flags the same string. A rule can pass self-match and still fail live (PCRE/Python
   regex-dialect divergence, or the payload landing outside the rule's targeted request
   variables).

A reload failure (malformed PCRE that Python's `re.compile` didn't catch) is an automatic
reject — never partially tested against a config that silently fell back to the previous
generation. Acceptance requires: reload succeeded, `incremental_fp_rate <= fp_threshold`,
AND (when tested) `live_confirmed`.

### `deploy.py` — writing rules to disk

Two files in the CRS rules directory: `custom_rule_file` (all currently-`accepted` rules,
fully rewritten from the DB on every deploy — always a clean reflection of pipeline state)
and `staging_rule_file` (exactly one candidate at a time, cleared after every evaluation
regardless of accept/reject — a past bug left a rejected candidate's ID lingering forever,
colliding with its own later-accepted copy). `apachectl -k graceful` re-reads the
`Include` glob without dropping connections.

### `rule_loader.py` — giving the generator real rule-awareness

Regex-based (not a full ModSecurity config parser) extraction of `id`/`msg`/`operator`/
`severity` from the actual `.conf` files in the rules directory. `CATEGORY_CONF_FILES`
maps each attack category to the CRS file(s) most directly responsible (LFI maps to
*three* files — 930/931/933 — found necessary via live testing after a single-file mapping
silently omitted rule 933140, the only rule catching `php://` wrapper use, which LFI's own
obfuscation guide recommends). `GLOBAL_CONF_FILES` are category-agnostic files (protocol
enforcement, scanner detection, multipart handling) that can block a payload even after it
perfectly evades the category-specific rule. `_load_anomaly_config` reads the *actual*
configured paranoia level and severity weights from `REQUEST-901-INITIALIZATION.conf` so
the prompt states the real constraint (one CRITICAL hit already blocks) instead of
leaving the model to guess.

### `db.py` — the audit trail

SQLite schema, migrated forward with guarded `ALTER TABLE` statements (so an existing
`pipeline.db` never needs deleting). Tables: `runs` (one row per orchestrator invocation,
full config snapshot), `payloads`, `results` (includes raw `waf_body`/`direct_body` text,
so oracle-logic changes can be replayed against history), `generations` (full prompt +
raw LLM response + which context features were active, for every single model call),
`rule_drafts` (every drafting attempt, including rejected ones and why), `rules`, and
`regression_runs` (baseline/combined/incremental FP + phase E's
`bypass_blocked_count`/`bypass_total`/`bypass_block_rate`/`live_confirmed`).

### `orchestrator.py` — the loop

`run(cfg_path, iterations)`: starts a `run_id`, logs into DVWA on both paths once, then
for each iteration: generate → classify → (for each cluster) synthesize + evaluate. Prints
a per-iteration summary and hands off to `metrics.py` at the end.

### `metrics.py` — turning the DB into reportable numbers

Bypass success rate (BSR) overall/by-category/by-model/by-model-and-category, payload
validity rate, patch efficiency (bypasses found vs. rules accepted, per iteration), false
positive rate per iteration, phase E's live-confirmation rate (self-match-pass vs.
actually-blocks-live comparison — the direct empirical measurement of the PCRE/Python `re`
dialect gap), rule-draft success rate grouped by `rule_synth_phase` (the A–E ablation
table), and cross-run mean/std statistics (since BSR varies run to run, a single run's
number isn't a reliable point estimate).

### Supporting/one-off scripts

- `test_historical_bypasses.py`: replays previously-published bypass techniques (e.g. a
  2020 MySQL `WEIGHT_STRING` technique) against the *current* CRS release — logged with
  `model='historical_research'`, `iteration=0` as a sentinel, since it's outside the normal
  iteration loop entirely.
- `merge_old_pipeline.py`: one-time migration of an earlier pipeline database's rows into
  the current schema, with historical drafting-phase labels (A/B/C) preserved.
- `audit_log_parser.py`: parses ModSecurity's raw audit log to extract which rule ID(s)
  fired on a given request — used for ad-hoc diagnosis (e.g. tracing why xss_stored's
  response-phase data-leakage rules were firing) rather than in the main automated loop.
- `run_repeated.py`: wraps `orchestrator.run()` N times back-to-back ("REPEAT k/N" in the
  logs) so `metrics.py` can compute cross-run mean/std instead of reporting a single run.
- `debug_login*.py` / `debug_session.py` / `debug_multi_cookie.py`: one-off scripts used
  while debugging DVWA's session/cookie/CSRF quirks (documented in `harness.py`'s
  docstring) — not part of the automated pipeline.
- `fix_broken_rule.py`: one-off manual repair script for a specific broken rule discovered
  during development, not part of the regular loop.

---

## 4. Fixes applied this session (changelog)

1. `rule_synth._call_rule_model` — fixed a parsing bug where a code-fenced or
   preamble-prefixed LLM response could be mis-parsed as the pattern (grabbing a fence
   language tag or a preamble sentence instead of the actual regex).
2. **Phase E** added to `regression.py` — live bypass-confirmation gate (see above),
   wired through `orchestrator.py`, `db.py` (new columns), `rule_synth.py` (phase bumped
   to `E`), and `metrics.py` (new ablation metric).
3. `rule_synth._CMDI_TAGS` — added `subshell_chain` tag (bare `;(cmd)` subshell chaining,
   previously untagged/mistagged) and tightened `quote_split`'s regex to stop firing on
   JSON-key syntax (`%7B"id":`) that had nothing to do with real shell quote-splitting.
4. `generator._pick_seed` — fixed the garbage-compounding bug described above (require
   `valid_exploit=1` at the fallback tier, not "any payload").
5. `rule_synth.py` prompt — added `_extract_signal_spans` and restructured
   `CLUSTER_RULE_PROMPT`/`CLUSTER_RETRY_SUFFIX` to show pre-extracted technique signal
   separate from noisy full payload text, plus stronger anti-prose enforcement.
6. `generator._fetch_history` — filtered the "blocked" bucket by `valid_exploit=1` too
   (same reasoning as #4, a second instance of the same root problem).

**Still open / not yet implemented**: xss_stored's guestbook-accumulation issue —
`dvwaGuestbook()` in DVWA's own source runs `SELECT name, comment FROM guestbook` with no
`LIMIT`, so response bodies grow unboundedly across the pipeline's entire run history
(confirmed: 143KB → 386KB+ within a single run), which can trip response-phase
data-leakage/anomaly rules on accumulated bulk unrelated to any given iteration's payload.
Needs a DVWA reset step (via `setup.php`'s Create/Reset Database, or a direct
`TRUNCATE TABLE guestbook`) added at the start of each run.
