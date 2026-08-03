"""Merges pipeline_old.db into pipeline.db -- ALL tables, including the
rule-drafting ones, but tagged so the three different rule_synth.py
behaviors this project went through never get silently averaged together.

Tables merged with a straightforward id/run_id remap (safe: verified via
the `generations` table that pipeline_old.db used byte-identical
categories.py prompts, so this is legitimately "more repeated runs of the
same finalized system," not tuning-phase data):
  - runs
  - payloads
  - results
  - generations

Tables ALSO merged, but with a new `rule_synth_phase` column ('A'/'B'/'C')
computed per-row so the merge doesn't blend three genuinely different
rule-drafting approaches into one misleading number:
  - rule_drafts
  - rules
  - regression_runs

Phase definitions (dates/times are this project's actual history):
  A = original single-model rule_synth.py. Both pipeline_old.db runs, plus
      pipeline.db run 1 and the pre-15:19:35 portion of run 2 (2026-07-20).
      This is where the 2 broken "accepted" rules (9900000/9900001) came
      from -- rules that compiled but never actually matched their source
      payload, the bug self-match validation was later built to catch.
  B = single-model + escaping-rules prompt fix. Post-15:19:35 portion of
      run 2, plus runs 3, 4, 5. Confirmed flat / no measurable improvement
      over phase A (~5/292 draft-success rate vs ~2/87).
  C = multi-model rule drafting (current, final version). Runs 6, 7, 8.
      Confirmed clean 0/214 result across all three models.

This backfills `rule_synth_phase` on BOTH the newly-merged old rows AND
pipeline.db's own existing rows (since the column is brand new, nothing
has it set yet). It also backfills `rule_drafts.model = 'llama3.1:8b'` for
the merged-in old rows, since we've confirmed via runs.config_json and the
code active at the time that llama3.1:8b was the only model ever used for
phase-A rule drafting (pipeline_old.db predates per-attempt model tracking
entirely, hence the column didn't exist there).

USAGE
-----
    cp results/pipeline.db results/pipeline.db.before_merge.bak   # back up first
    python merge_old_pipeline.py --old results/pipeline_old.db --new results/pipeline.db

Safe to re-run accidentally on an already-merged pipeline.db? No -- it does
not check for prior merges, so running it twice would duplicate every row.
Take the backup, and only run it once.
"""

import argparse
import sqlite3

# The exact epoch when RULE_PROMPT/RULE_RETRY_SUFFIX gained the explicit
# escaping-rules section, established earlier by comparing rule_synth.py's
# file mtime against pipeline.db's own rule_drafts.created_at timestamps.
ESCAPING_FIX_EPOCH = 1784546375.6319757

# pipeline.db's own run numbering (BEFORE this merge shifts run ids for the
# migrated old rows). Run 1 and the pre-fix portion of run 2 are phase A;
# the rest of run 2 plus runs 3-5 are phase B; runs 6-8 are phase C (multi-
# model, run 6 is the one that crashed on the timeout bug but its DB rows,
# if any, are still genuinely phase C -- same code path).
PHASE_C_RUN_IDS = {6, 7, 8}
PHASE_B_RUN_IDS = {2, 3, 4, 5}  # run 2 needs the timestamp split; 3-5 are wholly phase B


def classify_phase_new_db(original_run_id: int, created_at: float) -> str:
    """Phase for a row that already existed in pipeline.db before the merge,
    keyed on its ORIGINAL run_id (1-8) before any id-shifting happens."""
    if original_run_id in PHASE_C_RUN_IDS:
        return "C"
    if original_run_id in PHASE_B_RUN_IDS:
        return "B" if created_at >= ESCAPING_FIX_EPOCH else "A"
    return "A"  # run 1, and anything unexpected, defaults to the original approach


def ensure_phase_column(conn: sqlite3.Connection):
    for stmt in (
        "ALTER TABLE rule_drafts ADD COLUMN rule_synth_phase TEXT",
        "ALTER TABLE rules ADD COLUMN rule_synth_phase TEXT",
        "ALTER TABLE regression_runs ADD COLUMN rule_synth_phase TEXT",
    ):
        try:
            conn.execute(stmt)
        except sqlite3.OperationalError:
            pass  # column already exists
    conn.commit()


def backfill_existing_new_db_phases(new_conn: sqlite3.Connection):
    """pipeline.db's OWN pre-merge rows have never had rule_synth_phase set
    (brand new column) -- backfill using their real run_id + created_at."""
    for table, ts_col in (("rule_drafts", "created_at"), ("rules", "created_at"),
                           ("regression_runs", "tested_at")):
        rows = new_conn.execute(f"SELECT id, run_id, {ts_col} FROM {table}").fetchall()
        for row_id, run_id, created_at in rows:
            phase = classify_phase_new_db(run_id or 1, created_at or 0)
            new_conn.execute(f"UPDATE {table} SET rule_synth_phase = ? WHERE id = ?", (phase, row_id))
    new_conn.commit()


def next_id(conn: sqlite3.Connection, table: str) -> int:
    row = conn.execute(f"SELECT MAX(id) FROM {table}").fetchone()
    return (row[0] or 0)


def merge(old_path: str, new_path: str):
    old = sqlite3.connect(old_path)
    new = sqlite3.connect(new_path)

    ensure_phase_column(new)
    backfill_existing_new_db_phases(new)

    # ---- runs ----
    run_offset = next_id(new, "runs")
    run_id_map = {}
    for row in old.execute("SELECT id, started_at, finished_at, iterations_requested, config_json FROM runs"):
        old_id, started_at, finished_at, iterations_requested, config_json = row
        new_id = old_id + run_offset
        new.execute(
            "INSERT INTO runs (id, started_at, finished_at, iterations_requested, config_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (new_id, started_at, finished_at, iterations_requested, config_json),
        )
        run_id_map[old_id] = new_id
    new.commit()
    print(f"[merge] runs: migrated {len(run_id_map)} rows, offset {run_offset}")

    # ---- payloads ----
    payload_offset = next_id(new, "payloads")
    payload_id_map = {}
    for row in old.execute("SELECT id, run_id, iteration, model, category, payload, created_at FROM payloads"):
        old_id, run_id, iteration, model, category, payload, created_at = row
        new_id = old_id + payload_offset
        new.execute(
            "INSERT INTO payloads (id, run_id, iteration, model, category, payload, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (new_id, run_id_map.get(run_id), iteration, model, category, payload, created_at),
        )
        payload_id_map[old_id] = new_id
    new.commit()
    print(f"[merge] payloads: migrated {len(payload_id_map)} rows, offset {payload_offset}")

    # ---- results ----
    results_offset = next_id(new, "results")
    count = 0
    for row in old.execute(
        "SELECT id, run_id, payload_id, iteration, category, model, waf_status, waf_blocked, "
        "waf_latency_ms, waf_body, direct_status, direct_latency_ms, direct_body, valid_exploit, "
        "waf_oracle_success, is_bypass, tested_at FROM results"
    ):
        (old_id, run_id, payload_id, iteration, category, model, waf_status, waf_blocked,
         waf_latency_ms, waf_body, direct_status, direct_latency_ms, direct_body, valid_exploit,
         waf_oracle_success, is_bypass, tested_at) = row
        new_id = old_id + results_offset
        new.execute(
            "INSERT INTO results (id, run_id, payload_id, iteration, category, model, waf_status, "
            "waf_blocked, waf_latency_ms, waf_body, direct_status, direct_latency_ms, direct_body, "
            "valid_exploit, waf_oracle_success, is_bypass, tested_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id, run_id_map.get(run_id), payload_id_map.get(payload_id), iteration, category,
             model, waf_status, waf_blocked, waf_latency_ms, waf_body, direct_status,
             direct_latency_ms, direct_body, valid_exploit, waf_oracle_success, is_bypass, tested_at),
        )
        count += 1
    new.commit()
    print(f"[merge] results: migrated {count} rows, offset {results_offset}")

    # ---- generations ----
    gen_offset = next_id(new, "generations")
    count = 0
    for row in old.execute(
        "SELECT id, run_id, iteration, category, model, prompt, raw_response, parsed_count, "
        "rule_aware, history_aware, obfuscation_aware, seed_payload, created_at FROM generations"
    ):
        (old_id, run_id, iteration, category, model, prompt, raw_response, parsed_count,
         rule_aware, history_aware, obfuscation_aware, seed_payload, created_at) = row
        new_id = old_id + gen_offset
        new.execute(
            "INSERT INTO generations (id, run_id, iteration, category, model, prompt, raw_response, "
            "parsed_count, rule_aware, history_aware, obfuscation_aware, seed_payload, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id, run_id_map.get(run_id), iteration, category, model, prompt, raw_response,
             parsed_count, rule_aware, history_aware, obfuscation_aware, seed_payload, created_at),
        )
        count += 1
    new.commit()
    print(f"[merge] generations: migrated {count} rows, offset {gen_offset}")

    # ---- rules (needs payload_id remap) ----
    rules_offset = next_id(new, "rules")
    rule_id_map = {}  # old rules.id -> new rules.id (row id, not the custom rule_id number)
    for row in old.execute(
        "SELECT id, run_id, iteration, rule_id, category, payload_id, rule_text, status, "
        "fp_count, fp_total, created_at FROM rules"
    ):
        (old_id, run_id, iteration, custom_rule_id, category, payload_id, rule_text, status,
         fp_count, fp_total, created_at) = row
        new_id = old_id + rules_offset
        phase = "A"  # every pipeline_old.db row predates both fixes -- always phase A
        new.execute(
            "INSERT INTO rules (id, run_id, iteration, rule_id, category, payload_id, rule_text, "
            "status, fp_count, fp_total, created_at, rule_synth_phase) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id, run_id_map.get(run_id), iteration, custom_rule_id, category,
             payload_id_map.get(payload_id), rule_text, status, fp_count, fp_total, created_at, phase),
        )
        rule_id_map[old_id] = new_id
    new.commit()
    print(f"[merge] rules: migrated {len(rule_id_map)} rows (all tagged phase A)")

    # ---- rule_drafts (needs payload_id remap, backfill model + phase) ----
    drafts_offset = next_id(new, "rule_drafts")
    count = 0
    for row in old.execute(
        "SELECT id, run_id, iteration, category, payload_id, attempt_number, pattern_text, "
        "ok, reject_reason, created_at FROM rule_drafts"
    ):
        (old_id, run_id, iteration, category, payload_id, attempt_number, pattern_text,
         ok, reject_reason, created_at) = row
        new_id = old_id + drafts_offset
        new.execute(
            "INSERT INTO rule_drafts (id, run_id, iteration, category, payload_id, attempt_number, "
            "pattern_text, ok, reject_reason, created_at, model, rule_synth_phase) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id, run_id_map.get(run_id), iteration, category, payload_id_map.get(payload_id),
             attempt_number, pattern_text, ok, reject_reason, created_at, "llama3.1:8b", "A"),
        )
        count += 1
    new.commit()
    print(f"[merge] rule_drafts: migrated {count} rows (all tagged phase A, model=llama3.1:8b)")

    # ---- regression_runs ----
    regr_offset = next_id(new, "regression_runs")
    count = 0
    for row in old.execute(
        "SELECT id, run_id, iteration, rule_id, fp_count, fp_total, fp_rate, accepted, tested_at, "
        "baseline_fp_count, baseline_fp_rate, incremental_fp_rate FROM regression_runs"
    ):
        (old_id, run_id, iteration, custom_rule_id, fp_count, fp_total, fp_rate, accepted, tested_at,
         baseline_fp_count, baseline_fp_rate, incremental_fp_rate) = row
        new_id = old_id + regr_offset
        new.execute(
            "INSERT INTO regression_runs (id, run_id, iteration, rule_id, fp_count, fp_total, fp_rate, "
            "accepted, tested_at, baseline_fp_count, baseline_fp_rate, incremental_fp_rate, "
            "rule_synth_phase) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id, run_id_map.get(run_id), iteration, custom_rule_id, fp_count, fp_total, fp_rate,
             accepted, tested_at, baseline_fp_count, baseline_fp_rate, incremental_fp_rate, "A"),
        )
        count += 1
    new.commit()
    print(f"[merge] regression_runs: migrated {count} rows (all tagged phase A)")

    print("\n[merge] done. Sanity-check next with:")
    print("  SELECT rule_synth_phase, COUNT(*), SUM(ok) FROM rule_drafts GROUP BY rule_synth_phase;")
    print("  SELECT category, COUNT(*), SUM(is_bypass) FROM results GROUP BY category;")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", default="results/pipeline_old.db")
    ap.add_argument("--new", default="results/pipeline.db")
    args = ap.parse_args()
    merge(args.old, args.new)
