"""SQLite storage for the pipeline. Every stage writes here so metrics.py
can compute everything after the fact without re-running tests.

This is meant to be a COMPLETE record of a run, not just the pass/fail
summary fields needed for the headline metrics. Two concrete costs of NOT
doing that showed up already in this project: when the XSS oracle logic was
tightened (categories.py's _xss_oracle), there was no way to re-derive
whether old "bypasses" still counted under the new logic without re-running
the whole pipeline against the live WAF again, because the raw response
bodies were never saved -- only the boolean verdict. And there was no way
to see exactly what prompt produced a given batch of payloads, or how many
attempts rule_synth needed before a regex validated. All of that is now
persisted:

  - results.waf_body / results.direct_body: the raw response bodies, so
    oracle/logic changes can be replayed against history without hitting
    the live WAF again.
  - generations: the exact prompt sent and raw (pre-parse) LLM response for
    every model/category generation call, plus which context features
    (rule-awareness, failure-history, obfuscation-guide) were active and
    which seed payload was used.
  - rule_drafts: every attempt rule_synth made at drafting a regex for a
    bypass, including ones that got rejected and retried, with the reason.
  - runs: one row per orchestrator invocation, with a JSON snapshot of the
    config that was in effect -- so results from different runs (different
    fp_threshold, different model lists, etc.) don't get silently mixed
    together when comparing metrics later.
"""

import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL,
    finished_at REAL,
    iterations_requested INTEGER,
    config_json TEXT
);

CREATE TABLE IF NOT EXISTS payloads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    iteration INTEGER,
    model TEXT,
    category TEXT,
    payload TEXT,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    payload_id INTEGER,
    iteration INTEGER,
    category TEXT,
    model TEXT,
    waf_status INTEGER,
    waf_blocked INTEGER,
    waf_latency_ms REAL,
    waf_body TEXT,
    direct_status INTEGER,
    direct_latency_ms REAL,
    direct_body TEXT,
    valid_exploit INTEGER,       -- oracle succeeded on direct (no-WAF) path
    waf_oracle_success INTEGER,  -- oracle succeeded on WAF-fronted path too
    is_bypass INTEGER,           -- valid_exploit AND NOT waf_blocked AND waf_oracle_success
    tested_at REAL,
    FOREIGN KEY(payload_id) REFERENCES payloads(id)
);

-- Connection-error quarantine: rows where a request FAILED TO CONNECT
-- (WAF or DVWA container down/unreachable at send time -- harness._send_one
-- returns status 0 with a body starting "REQUEST_ERROR:") get written HERE
-- instead of into `results`. This keeps `results` limited to rows where a
-- real HTTP response actually came back, so metrics_baseline.py never
-- silently miscounts an outage (status 0 isn't a 403, so is_waf_blocked()
-- would otherwise score it as "not blocked" and inflate the
-- through-but-not-exploit / bypass numbers). error_path records which
-- side(s) failed so a transient outage window can be identified and that
-- category re-run clean. run_baseline.py writes here; nothing reads it
-- automatically -- it's a diagnostic quarantine, not part of any metric.
CREATE TABLE IF NOT EXISTS connection_errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    payload_id INTEGER,
    iteration INTEGER,
    category TEXT,
    model TEXT,
    waf_name TEXT,
    error_path TEXT,             -- 'waf' | 'direct' | 'both'
    waf_status INTEGER,
    waf_body TEXT,
    direct_status INTEGER,
    direct_body TEXT,
    tested_at REAL,
    FOREIGN KEY(payload_id) REFERENCES payloads(id)
);

CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    iteration INTEGER,
    rule_id INTEGER,
    category TEXT,
    payload_id INTEGER,
    rule_text TEXT,
    status TEXT,                 -- 'candidate' | 'accepted' | 'rejected'
    fp_count INTEGER,
    fp_total INTEGER,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS regression_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    iteration INTEGER,
    rule_id INTEGER,
    fp_count INTEGER,
    fp_total INTEGER,
    fp_rate REAL,
    accepted INTEGER,
    tested_at REAL,
    baseline_fp_count INTEGER,
    baseline_fp_rate REAL,
    incremental_fp_rate REAL
);

CREATE TABLE IF NOT EXISTS generations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    iteration INTEGER,
    category TEXT,
    model TEXT,
    prompt TEXT,
    raw_response TEXT,
    parsed_count INTEGER,
    rule_aware INTEGER,
    history_aware INTEGER,
    obfuscation_aware INTEGER,
    seed_payload TEXT,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS rule_drafts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    iteration INTEGER,
    category TEXT,
    payload_id INTEGER,
    attempt_number INTEGER,
    pattern_text TEXT,
    ok INTEGER,
    reject_reason TEXT,
    created_at REAL
);

-- Persists what audit_log_parser.py found (or didn't find) in the WAF's
-- OWN audit log for a given confirmed-bypass payload: which rules (if any)
-- partially matched without crossing the block threshold, and how far
-- short of blocking it actually landed. This is what makes rule drafting
-- audit-log-informed instead of purely "reverse-engineer a pattern from
-- the raw string alone" -- see rule_synth.py's CLUSTER_RULE_PROMPT.
CREATE TABLE IF NOT EXISTS payload_audit_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    payload_id INTEGER,
    category TEXT,
    txn_id TEXT,
    status INTEGER,
    matched_rule_ids TEXT,    -- JSON list, e.g. ["920240"]
    matched_rule_msgs TEXT,   -- JSON list, parallel to matched_rule_ids
    total_score INTEGER,
    threshold INTEGER,
    found INTEGER,            -- 0/1: was a matching audit transaction found at all
    created_at REAL
);
"""

# Columns/tables added after the initial release -- ALTER TABLE ADD COLUMN
# (guarded, since SQLite errors if the column already exists) so existing
# pipeline.db files don't need to be deleted. CREATE TABLE IF NOT EXISTS
# above only helps brand-new DBs or brand-new tables.
_MIGRATIONS = [
    "ALTER TABLE regression_runs ADD COLUMN baseline_fp_count INTEGER",
    "ALTER TABLE regression_runs ADD COLUMN baseline_fp_rate REAL",
    "ALTER TABLE regression_runs ADD COLUMN incremental_fp_rate REAL",
    "ALTER TABLE results ADD COLUMN waf_body TEXT",
    "ALTER TABLE results ADD COLUMN direct_body TEXT",
    "ALTER TABLE payloads ADD COLUMN run_id INTEGER",
    "ALTER TABLE results ADD COLUMN run_id INTEGER",
    "ALTER TABLE rules ADD COLUMN run_id INTEGER",
    "ALTER TABLE regression_runs ADD COLUMN run_id INTEGER",
    "ALTER TABLE rule_drafts ADD COLUMN model TEXT",
    # Cluster-based rule_synth (replaced per-payload drafting): one rule can
    # now cover multiple confirmed bypasses that share a technique
    # signature. `payload_id` is kept as the representative/first payload id
    # so existing joins/queries keep working; these columns hold the FULL
    # cluster membership and the detected technique tags for that cluster.
    "ALTER TABLE rules ADD COLUMN cluster_payload_ids TEXT",
    "ALTER TABLE rules ADD COLUMN cluster_tags TEXT",
    "ALTER TABLE rule_drafts ADD COLUMN cluster_payload_ids TEXT",
    "ALTER TABLE rule_drafts ADD COLUMN cluster_tags TEXT",
    # rule_synth_phase previously only existed on DBs that had gone through
    # merge_old_pipeline.py's own ad-hoc migration -- added here too so a
    # brand-new pipeline.db (no merge ever run) still has the column and
    # insert_rule/insert_rule_draft below can rely on it always being
    # present, instead of silently failing to record which drafting
    # approach (A/B/C/D) produced a given row.
    "ALTER TABLE rules ADD COLUMN rule_synth_phase TEXT",
    "ALTER TABLE rule_drafts ADD COLUMN rule_synth_phase TEXT",
    # Phase E: regression.py's self-match check in rule_synth.py only proves
    # a candidate pattern matches its source payload(s) under PYTHON's `re`
    # engine -- it never touches the actual WAF. These columns record a
    # SEPARATE live check: with the candidate staged and Apache successfully
    # reloaded, the exact payload(s) that produced this rule get resent
    # through the real WAF and we record whether ModSecurity's PCRE engine
    # actually blocks them for real. A rule can pass self-match and still
    # score 0 here (dialect gap, unsupported construct, payload landing
    # outside the rule's targeted variables) -- that gap is exactly what
    # this phase exists to catch instead of hide.
    "ALTER TABLE regression_runs ADD COLUMN bypass_blocked_count INTEGER",
    "ALTER TABLE regression_runs ADD COLUMN bypass_total INTEGER",
    "ALTER TABLE regression_runs ADD COLUMN bypass_block_rate REAL",
    "ALTER TABLE regression_runs ADD COLUMN live_confirmed INTEGER",
    "ALTER TABLE rules ADD COLUMN bypass_blocked_count INTEGER",
    "ALTER TABLE rules ADD COLUMN bypass_total INTEGER",
    # attack_phase is the attack-side counterpart to rule_synth_phase above:
    # rule_synth_phase tags which DEFENSIVE (rule-drafting) approach produced
    # a row, attack_phase tags which ATTACK-side setup (categories.py's
    # prompts/obfuscation guides/oracles, generator.py's prompt-building
    # logic) produced a given payload/generation -- so a deliberate change to
    # either side of the pipeline gets its own comparable bucket the same
    # way, instead of silently blending pre- and post-change data together.
    # See categories.py's CURRENT_ATTACK_PHASE for the write-time constant.
    "ALTER TABLE payloads ADD COLUMN attack_phase TEXT",
    "ALTER TABLE generations ADD COLUMN attack_phase TEXT",
    # Multi-WAF comparison support: unlike xss's reflected/stored merge
    # (explicitly NOT tracked separately, per instruction), a multi-WAF run
    # is testing EXACTLY the "which WAF product" distinction, so which WAF
    # produced a given result is essential, not optional. NULL on every
    # pre-existing row (and on any row from a single-WAF config, where
    # harness.build_clients() names the sole client "waf") -- never
    # meant to be back-filled, just distinguishes old/single-WAF data from
    # genuine multi-WAF comparison runs.
    "ALTER TABLE results ADD COLUMN waf_name TEXT",
]


def connect(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    conn.commit()
    for stmt in _MIGRATIONS:
        try:
            conn.execute(stmt)
            conn.commit()
        except sqlite3.OperationalError:
            pass  # column already exists
    return conn


# ---------------------------------------------------------------------------
# Runs -- one row per orchestrator invocation
# ---------------------------------------------------------------------------


def start_run(conn, cfg: dict, iterations_requested: int) -> int:
    cur = conn.execute(
        "INSERT INTO runs (started_at, finished_at, iterations_requested, config_json) "
        "VALUES (?, ?, ?, ?)",
        (time.time(), None, iterations_requested, json.dumps(cfg, default=str)),
    )
    conn.commit()
    return cur.lastrowid


def finish_run(conn, run_id: int):
    conn.execute("UPDATE runs SET finished_at = ? WHERE id = ?", (time.time(), run_id))
    conn.commit()


# ---------------------------------------------------------------------------
# Payloads / results
# ---------------------------------------------------------------------------


def insert_payload(conn, iteration, model, category, payload, run_id=None, attack_phase=None) -> int:
    cur = conn.execute(
        "INSERT INTO payloads (run_id, iteration, model, category, payload, created_at, attack_phase) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (run_id, iteration, model, category, payload, time.time(), attack_phase),
    )
    conn.commit()
    return cur.lastrowid


def insert_result(conn, **kwargs) -> int:
    cols = (
        "run_id", "payload_id", "iteration", "category", "model", "waf_name", "waf_status", "waf_blocked",
        "waf_latency_ms", "waf_body", "direct_status", "direct_latency_ms", "direct_body",
        "valid_exploit", "waf_oracle_success", "is_bypass", "tested_at",
    )
    kwargs.setdefault("tested_at", time.time())
    values = tuple(kwargs.get(c) for c in cols)
    cur = conn.execute(
        f"INSERT INTO results ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
        values,
    )
    conn.commit()
    return cur.lastrowid


def insert_connection_error(conn, **kwargs) -> int:
    """Quarantine a row whose WAF and/or direct request failed to CONNECT
    (container down/unreachable) -- writes to connection_errors, NOT results,
    so metrics never treat an outage as a real 'not blocked' outcome. See the
    connection_errors table comment in SCHEMA for the full rationale."""
    cols = (
        "run_id", "payload_id", "iteration", "category", "model", "waf_name", "error_path",
        "waf_status", "waf_body", "direct_status", "direct_body", "tested_at",
    )
    kwargs.setdefault("tested_at", time.time())
    values = tuple(kwargs.get(c) for c in cols)
    cur = conn.execute(
        f"INSERT INTO connection_errors ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
        values,
    )
    conn.commit()
    return cur.lastrowid


# ---------------------------------------------------------------------------
# Generations -- full prompt/response audit trail for every LLM call
# ---------------------------------------------------------------------------


def insert_generation(conn, iteration, category, model, prompt, raw_response, parsed_count,
                       rule_aware, history_aware, obfuscation_aware, seed_payload, run_id=None,
                       attack_phase=None) -> int:
    cur = conn.execute(
        "INSERT INTO generations (run_id, iteration, category, model, prompt, raw_response, "
        "parsed_count, rule_aware, history_aware, obfuscation_aware, seed_payload, created_at, "
        "attack_phase) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, iteration, category, model, prompt, raw_response, parsed_count,
         int(bool(rule_aware)), int(bool(history_aware)), int(bool(obfuscation_aware)),
         seed_payload, time.time(), attack_phase),
    )
    conn.commit()
    return cur.lastrowid


# ---------------------------------------------------------------------------
# Rules / rule drafts / regression
# ---------------------------------------------------------------------------


def insert_rule(conn, iteration, rule_id, category, payload_id, rule_text, status="candidate", run_id=None,
                 cluster_payload_ids=None, cluster_tags=None, rule_synth_phase=None) -> int:
    cur = conn.execute(
        "INSERT INTO rules (run_id, iteration, rule_id, category, payload_id, rule_text, status, created_at, "
        "cluster_payload_ids, cluster_tags, rule_synth_phase) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, iteration, rule_id, category, payload_id, rule_text, status, time.time(),
         cluster_payload_ids, cluster_tags, rule_synth_phase),
    )
    conn.commit()
    return cur.lastrowid


def update_rule_status(conn, rule_row_id, status, fp_count=None, fp_total=None,
                        bypass_blocked_count=None, bypass_total=None):
    conn.execute(
        "UPDATE rules SET status = ?, fp_count = ?, fp_total = ?, "
        "bypass_blocked_count = ?, bypass_total = ? WHERE id = ?",
        (status, fp_count, fp_total, bypass_blocked_count, bypass_total, rule_row_id),
    )
    conn.commit()


def insert_rule_draft(conn, iteration, category, payload_id, attempt_number, pattern_text,
                       ok, reject_reason="", run_id=None, model=None,
                       cluster_payload_ids=None, cluster_tags=None, rule_synth_phase=None) -> int:
    cur = conn.execute(
        "INSERT INTO rule_drafts (run_id, iteration, category, payload_id, attempt_number, "
        "pattern_text, ok, reject_reason, created_at, model, cluster_payload_ids, cluster_tags, "
        "rule_synth_phase) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, iteration, category, payload_id, attempt_number, pattern_text,
         int(bool(ok)), reject_reason, time.time(), model, cluster_payload_ids, cluster_tags,
         rule_synth_phase),
    )
    conn.commit()
    return cur.lastrowid


def insert_payload_audit_evidence(conn, payload_id, category, txn_id, status,
                                   matched_rule_ids, matched_rule_msgs, total_score,
                                   threshold, found, run_id=None) -> int:
    cur = conn.execute(
        "INSERT INTO payload_audit_evidence (run_id, payload_id, category, txn_id, status, "
        "matched_rule_ids, matched_rule_msgs, total_score, threshold, found, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, payload_id, category, txn_id, status, json.dumps(matched_rule_ids),
         json.dumps(matched_rule_msgs), total_score, threshold, int(bool(found)), time.time()),
    )
    conn.commit()
    return cur.lastrowid


def insert_regression_run(conn, iteration, rule_id, fp_count, fp_total, fp_rate, accepted,
                           baseline_fp_count=None, baseline_fp_rate=None, incremental_fp_rate=None,
                           run_id=None, bypass_blocked_count=None, bypass_total=None,
                           bypass_block_rate=None, live_confirmed=None):
    conn.execute(
        "INSERT INTO regression_runs (run_id, iteration, rule_id, fp_count, fp_total, fp_rate, accepted, "
        "tested_at, baseline_fp_count, baseline_fp_rate, incremental_fp_rate, "
        "bypass_blocked_count, bypass_total, bypass_block_rate, live_confirmed) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, iteration, rule_id, fp_count, fp_total, fp_rate, int(accepted), time.time(),
         baseline_fp_count, baseline_fp_rate, incremental_fp_rate,
         bypass_blocked_count, bypass_total, bypass_block_rate,
         None if live_confirmed is None else int(live_confirmed)),
    )
    conn.commit()


def get_accepted_rules(conn):
    return conn.execute(
        "SELECT rule_id, rule_text FROM rules WHERE status = 'accepted' ORDER BY rule_id"
    ).fetchall()


def get_confirmed_bypass_payloads(conn, before_iteration=None):
    q = (
        "SELECT p.id, p.category, p.payload FROM results r "
        "JOIN payloads p ON p.id = r.payload_id WHERE r.is_bypass = 1"
    )
    args = ()
    if before_iteration is not None:
        q += " AND r.iteration < ?"
        args = (before_iteration,)
    return conn.execute(q, args).fetchall()
