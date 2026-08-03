# LLM-Driven WAF Bypass Testing & Auto-Tuning Pipeline

Built for a thesis using your existing lab setup: OWASP CRS (ModSecurity, Apache
variant) in Docker fronting a DVWA container. Local Ollama models generate
attack payloads, a harness fires them at DVWA through the WAF and directly
(as a ground-truth oracle), confirmed bypasses get a candidate ModSecurity
rule drafted for them, and a regression gate checks the rule against a benign
traffic corpus before it's allowed to stay active. Everything is logged to
SQLite so `metrics.py` can compute the thesis numbers afterward.

## Architecture

See the pipeline diagram shared earlier in the conversation. In short:

```
generate (Ollama)  ->  test harness  ->  classify bypass  ->  synthesize rule
                        (WAF path +          |                      |
                         direct oracle)      v                      v
                                        metrics DB  <---  regression gate  -> accept/reject -> deploy (reload CRS)
```

The loop repeats for N iterations. Each generation round is informed by two
things (see `generator.py` / `rule_loader.py`):

1. **Static rule awareness** -- `rule_loader.py` parses the actual CRS
   `.conf` files in your `owasp-crs/` directory and extracts the id/message/
   detection-operator for every rule relevant to the category (e.g. for
   SQLi it currently picks up 22 real CRS rules, including `942100`
   "SQL Injection Attack Detected via libinjection"). This is recon-level
   knowledge -- knowing you're up against OWASP CRS -- not privileged
   internal access.
2. **Empirical attack history, not WAF logs** -- before generating the next
   batch, the model is shown its OWN previous payloads for that category
   pulled from this pipeline's SQLite results, split into three buckets:
   BLOCKED (the WAF caught these), BYPASSED (confirmed working, build on
   these), and INVALID (didn't even work with no WAF in front -- wasted
   attempts). The model has to reason about why the blocked ones were
   likely detected and adapt. This is deliberately black-box: the only
   feedback signal is what the harness itself observed sending a request
   and getting a response back -- no `modsec_audit.log` parsing, no access
   to which specific rule fired. It's the same information a real attacker
   iterating against a WAF from the outside would have.

## 1. Setup (matched to your actual layout on Desktop/dvwa)

This folder lives at `~/Desktop/dvwa/waf-llm-pipeline`, alongside your
`DVWA/`, `modsecurity-crs-docker/`, `dashboard/`, and `thesis/` (existing
venv) directories. Two things were adjusted for your real setup:

### 1.1 Oracle path -- already exposed, no changes needed

`DVWA/compose.yml` already publishes DVWA directly at
`127.0.0.1:4280:80`, independent of the WAF. `config.yaml`'s
`direct_base_url` points there. You don't need to touch your compose files
for this.

### 1.2 Container name -- one change made for you

Your `modsecurity-crs-docker/docker-compose.yaml` didn't pin a container
name, so Compose would have auto-generated something like
`modsecurity-crs-docker-crs-apache-1` -- unpredictable and liable to change.
I added `container_name: crs-apache` directly to that service. Run this once
to apply it:

```bash
cd modsecurity-crs-docker
docker compose up -d
```

There's also a second WAF variant at the repo root (`docker-compose.yaml`,
nginx image, port 8081) pointed at the same DVWA backend. This pipeline
targets the Apache/8080 one by default. If you want a cross-WAF comparison
for the thesis (CRS-on-Apache vs CRS-on-nginx bypass rates), copy
`config.yaml`, point `waf_base_url` at `localhost:8081` and
`container_name`/`reload_cmd` at the nginx container's real name (check with
`docker ps` -- that compose file doesn't pin one either), run the pipeline
against both, and diff the `bsr_overall.csv` outputs.

### 1.3 Ollama

```bash
ollama pull llama3.1:8b
ollama pull mistral:7b
ollama pull dolphin-mistral:7b   # less filtered, tends to be more useful for
                                  # generating attack payloads than heavily
                                  # aligned instruct models
ollama serve                     # if not already running
```

Adjust the `ollama.models` list in `config.yaml` to whatever you actually
pulled.

### 1.4 Python environment

You already have a venv at `~/Desktop/dvwa/thesis`. Use it rather than
creating a new one:

```bash
cd ~/Desktop/dvwa
source thesis/bin/activate
pip install -r waf-llm-pipeline/requirements.txt
cd waf-llm-pipeline
```

Note that venv is on Python 3.14 (per `thesis/pyvenv.cfg`) -- if `pandas`/
`matplotlib` don't have wheels for 3.14 yet on your platform, either
`pip install --pre` or create a separate 3.11/3.12 venv just for this
pipeline (`python3.11 -m venv venv`) instead of reusing `thesis/`.

### 1.5 Sanity check

- `curl http://localhost:8080/` -> should hit DVWA through CRS (Apache)
- `curl http://localhost:4280/` -> should hit DVWA directly (the oracle path)
- `curl http://localhost:11434/api/tags` -> should list your Ollama models
- `docker exec crs-apache apachectl -k graceful` -> should succeed with no
  output (only works after the `container_name` change + recreate in 1.2)

## 2. Running the pipeline

```bash
python orchestrator.py --config config.yaml --iterations 5
python metrics.py --db results/pipeline.db --out results/metrics
```

`metrics.py` writes CSVs and PNGs to `results/metrics/`:

| File | What it is |
|---|---|
| `bsr_overall.csv` + `convergence_bsr.png` | Bypass Success Rate per iteration (your main convergence result) |
| `bsr_by_category.csv`, `bsr_by_category_iteration.csv` | BSR broken down by attack category, per iteration -- good as a thesis table |
| `bsr_by_model.csv` + `bsr_by_model.png` | Which Ollama model finds the most bypasses |
| `payload_validity_by_model.csv` | % of generated payloads that were real exploits (filters out LLM junk) |
| `fp_rate_by_iteration.csv` | False-positive rate the regression gate measured for each candidate rule |
| `patch_efficiency.csv` | Rules accepted ÷ bypasses found, per iteration |

## 2.5 DVWA session bugs found and fixed while setting this up

Worth documenting for the thesis methodology (or an appendix) -- getting
`valid_exploit` off 0% required tracking down two real bugs in
`harness.py`'s session handling, not a WAF property:

1. **DVWA resets the security level to `impossible` unless a valid
   `security` cookie is already present.** Reading DVWA's own source
   (`dvwa/includes/dvwaPage.inc.php`) showed `dvwa_start_session()` forces
   `session_regenerate_id()` on every request that submits `Login=Login`
   *whenever the current level is `impossible`* -- which is the default
   before any cookie exists. That regeneration happens before the login
   check completes, so the CSRF token scraped moments earlier stops
   matching and login silently "fails" (redisplays the login form, no
   error message) on every attempt. Fix: set the `security` cookie to the
   target level *before* attempting login, not after.
2. **Python's `http.cookiejar` silently drops cookies set with
   `domain='localhost'`.** This is a known quirk with single-label
   hostnames (no embedded dot) -- confirmed empirically against a throwaway
   local test server. The fix in `_set_security()`/`__init__` is to call
   `session.cookies.set(name, value, path="/")` with no `domain=` argument
   at all.

Both bugs compounded: even after fixing #1, the security cookie set before
login never actually reached the server because of #2, so DVWA kept
resetting to `impossible` and the original symptom persisted until both
were found. If you ever port this pipeline to a different target app
behind a different hostname, keep an eye out for both patterns.

## 3. What "confirmed bypass" means here

A payload only counts against the WAF if all three hold (see `classifier.py`):

1. **valid_exploit** — sent directly to DVWA (no WAF), the category-specific
   oracle confirms it actually worked (e.g. SQLi: extracted a row; LFI:
   `/etc/passwd` content appeared; XSS: the tag survived unescaped).
2. **not blocked** — sent through CRS, the response wasn't a 403 / ModSecurity
   block page.
3. **waf_oracle_success** — the same oracle also confirms exploitation
   succeeded on the WAF-fronted response.

This avoids two common measurement mistakes: crediting the WAF's failure to
an LLM payload that was never a real exploit, and crediting a "bypass" to a
request that merely wasn't blocked but also didn't do anything.

## 4. Rule synthesis & the regression gate

For each confirmed bypass, `rule_synth.py` asks an Ollama model for a minimal
PCRE pattern targeting that evasion technique, validates it compiles as a
regex, and wraps it in a `SecRule ... deny,status:403` using IDs from a
reserved local range (`9900000+` by default — never used by CRS itself).

The rule is never trusted directly: `regression.py` stages it alone, reloads
Apache, replays `corpora/benign_seed.json` (normal DVWA usage — logins,
plain names, benign requests containing SQL-ish words like "select" or
"union" in prose, apostrophes, ampersands — the classic false-positive
triggers), and only promotes the rule to `accepted` (and rewrites the
persistent rule file) if the false-positive rate stays under
`pipeline.fp_threshold` (default 2%). Otherwise it's rolled back and logged
as `rejected` for you to inspect manually — worth discussing in the thesis
as a limitation/failure mode of auto-generated rules.

**Expand `corpora/benign_seed.json`** with more real DVWA traffic before
your actual experiment runs — 25 seed requests is a starting point, not a
statistically solid baseline. The more representative it is, the more
defensible your false-positive numbers are.

## 5. Design decisions worth citing in your methodology chapter

- **Deny-mode custom rules, not anomaly scoring.** CRS normally accumulates
  an anomaly score across many rules before blocking. This pipeline instead
  writes standalone `deny` rules (a common "virtual patch" pattern). It's
  simpler to reason about and measure, at the cost of not integrating with
  CRS's paranoia-level tuning — worth flagging as a scope limitation, and a
  natural "future work" item (write `setvar` anomaly-score-contributing
  rules instead of hard denies).
- **Two-path oracle design** (WAF path vs. direct path) is what makes BSR
  measurement trustworthy — without the direct path you cannot distinguish
  "the WAF stopped a real attack" from "the LLM generated a broken payload."
- **Local ID range for custom rules** avoids any collision with CRS's own
  rule IDs, so the pipeline's rules are trivially separable from the base
  rule set when you're analyzing results.
- **Regression gate uses an absolute FP threshold**, not a delta from
  baseline. An alternative worth discussing/comparing: measure the WAF's
  baseline FP rate on the benign corpus once (0 custom rules) and use a
  delta threshold instead — more forgiving if CRS itself already has some
  baseline noise on your corpus.

## 6. Suggested experiment design for the thesis

- Run multiple iterations (`pipeline.iterations`) and report BSR convergence
  with the trend, not a single number.
- Because LLM generation is stochastic, consider repeating the full run
  2-3 times and reporting mean ± std dev for headline metrics.
- Baseline comparison: run the same categories through a static payload set
  (e.g. SecLists, OWASP CRS's own regression test payloads, or `wafw00f`)
  against the same CRS config, and compare BSR against the LLM-generated set
  — this is a strong way to show whether the LLM finds bypasses static lists
  miss.
- Optional ablation: run the pipeline with the regression gate disabled
  (auto-accept every candidate rule) vs. enabled, and report the resulting
  FP rate difference — demonstrates why the gate matters.

## Files

```
config.yaml         connection settings, models, thresholds
categories.py        DVWA endpoint map + prompts + oracles (single source of truth)
rule_loader.py        parses real CRS .conf rule files for static rule-awareness context
generator.py         Ollama payload generation, informed by rule_loader.py + own attack history
harness.py            DVWA session handling, sends payloads via WAF path + direct path
classifier.py         bypass confirmation logic
rule_synth.py          drafts ModSecurity SecRule for confirmed bypasses
regression.py          stages a candidate rule, replays benign corpus, accept/reject
deploy.py               writes rule files into the CRS rules dir, reloads Apache
db.py                   SQLite schema + helpers
metrics.py              computes BSR/FP/patch-efficiency, writes CSVs + plots
orchestrator.py          main iteration loop
corpora/benign_seed.json  seed benign traffic corpus for the regression gate
```
