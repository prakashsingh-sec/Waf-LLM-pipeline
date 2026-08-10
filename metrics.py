"""Computes the thesis metrics from the pipeline's SQLite DB and writes
CSV summaries + PNG plots to results/metrics/.

Metrics produced:
  - Bypass Success Rate (BSR) per category per iteration + overall
  - Convergence curve: BSR per iteration (should trend down WITHIN a run of
    a given length -- overall_bsr_per_iteration() alone pools every run
    together by raw iteration number regardless of how long each run was,
    which conflates "later iteration" with "which specific runs are even
    long enough to reach it" and can produce a fake declining shape;
    bsr_per_iteration_by_run_length() is the version that actually isolates
    a same-length within-run trend -- see its docstring for the real data
    that exposed this)
  - Payload validity rate: % of generated payloads that were real exploits
    (oracle succeeded on the direct/no-WAF path), per model
  - Per-model BSR comparison (which model finds more bypasses)
  - False positive rate per iteration (from regression_runs)
  - Patch efficiency: bypasses closed per rule accepted, per iteration
"""

import argparse
from pathlib import Path

import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import db


def _load_tables(conn):
    payloads = pd.read_sql_query("SELECT * FROM payloads", conn)
    results = pd.read_sql_query("SELECT * FROM results", conn)
    rules = pd.read_sql_query("SELECT * FROM rules", conn)
    regression = pd.read_sql_query("SELECT * FROM regression_runs", conn)
    runs = pd.read_sql_query("SELECT * FROM runs", conn)
    # If the SQLi oracle was re-scored (rescore_sqli.py --apply), prefer the
    # corrected columns. They are populated for SQLi rows only (NULL elsewhere),
    # so .fillna() keeps the original value for cmdi/xss/lfi. This makes EVERY
    # downstream metric use the coercion-corrected SQLi numbers automatically.
    # Guarded on column presence, so DBs that were never re-scored are unaffected.
    if "is_bypass_corr" in results.columns:
        results["is_bypass"] = results["is_bypass_corr"].fillna(results["is_bypass"])
    if "valid_exploit_corr" in results.columns:
        results["valid_exploit"] = results["valid_exploit_corr"].fillna(results["valid_exploit"])
    return payloads, results, rules, regression, runs


def _collapse_multi_target_rows(results: pd.DataFrame) -> pd.DataFrame:
    """xss's merged reflected+stored testing (categories.py's extra_targets,
    consumed by harness.py's send_all_targets) fires the SAME generated
    payload at two targets, writing TWO rows to `results` for one
    payload_id -- one per target, with no column distinguishing which is
    which (deliberate, per the decision not to track reflected/stored
    separately). Left as-is, every metric below that does
    .agg(tested=("id","count"), bypasses=("is_bypass","sum")) would silently
    double-count every xss payload as two test attempts instead of one, and
    would count it as two separate bypasses if both targets happened to
    succeed, or miss that it bypassed at all if only counted the row where
    the OTHER target was blocked. sqli/cmdi/lfi have exactly one target per
    payload, so this is a no-op for them -- grouping by an already-unique
    (payload_id, waf_name) pair just returns the same rows back.

    Collapses to one row per (payload_id, waf_name): a payload counts as
    tested once, and as a bypass if it succeeded through EITHER target
    (is_bypass/valid_exploit/waf_oracle_success OR'd via max() across the
    target rows). waf_name is included in the group key so this does NOT
    collapse across different WAF products in a multi-WAF run -- bypassing
    crs-apache AND safeline with the same payload is genuinely two separate
    facts worth keeping, only the reflected/stored duplication within a
    single WAF is the artifact being removed here."""
    if results.empty:
        return results
    group_keys = ["payload_id"]
    if "waf_name" in results.columns:
        group_keys.append("waf_name")
    or_cols = {"is_bypass", "valid_exploit", "waf_oracle_success"}
    agg_map = {
        col: ("max" if col in or_cols else "first")
        for col in results.columns
        if col not in group_keys
    }
    return results.groupby(group_keys, dropna=False).agg(agg_map).reset_index()


def bypass_success_rate(results: pd.DataFrame) -> pd.DataFrame:
    grp = results.groupby(["iteration", "category"]).agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum")
    )
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index()


def bsr_by_waf(results: pd.DataFrame) -> pd.DataFrame:
    """Only meaningful for a multi-WAF comparison run (config_multi_waf.yaml
    style, dvwa.waf_targets) -- results.waf_name is NULL for every row from
    a classic single-WAF config, so this returns empty in that case rather
    than one meaningless bucket. This is the whole point of a multi-WAF
    run: which WAF PRODUCT actually blocked more of the same generated
    payloads, holding everything else (models, categories, prompts)
    constant."""
    if results.empty or "waf_name" not in results.columns:
        return pd.DataFrame()
    scoped = results.dropna(subset=["waf_name"])
    if scoped.empty:
        return scoped
    grp = scoped.groupby("waf_name").agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum")
    ).reset_index()
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp


def bsr_by_waf_and_category(results: pd.DataFrame) -> pd.DataFrame:
    """Same as bsr_by_waf but broken down per category too -- e.g. does
    SafeLine beat CRS on lfi specifically but lose on sqli."""
    if results.empty or "waf_name" not in results.columns:
        return pd.DataFrame()
    scoped = results.dropna(subset=["waf_name"])
    if scoped.empty:
        return scoped
    grp = scoped.groupby(["waf_name", "category"]).agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum")
    ).reset_index()
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp


def overall_bsr_per_iteration(results: pd.DataFrame) -> pd.DataFrame:
    """CAUTION reading this as a convergence curve: it pools EVERY run
    together by raw iteration number, regardless of how many iterations
    each run actually requested. Confirmed via real data (2026-07) that
    this conflates two unrelated things -- e.g. this project's runs mix
    5-iteration runs (older, lower BSR: ~2-3%) with 2-iteration runs
    (newer, ~9-13% BSR). Since the 2-iteration runs have no iteration-3+
    rows at all, iteration buckets 3+ end up made ENTIRELY of the older,
    lower-performing runs -- producing an apparent "BSR declines over
    iterations" shape that is actually just "which specific runs are even
    able to contribute to this bucket," not a real within-run trend. The
    n_runs column makes that mixing visible directly in this table instead
    of hiding it; see bsr_per_iteration_by_run_length() for the comparison
    that actually isolates a same-length within-run trend.
    """
    grp = results.groupby("iteration").agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum"),
        n_runs=("run_id", "nunique"),
    )
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index()


def bsr_per_iteration_by_run_length(results: pd.DataFrame, runs: pd.DataFrame) -> pd.DataFrame:
    """The comparison overall_bsr_per_iteration() can't make honestly:
    groups BSR-per-iteration separately for each distinct
    iterations_requested value, so a 5-iteration run's iteration-3 data
    never gets blended with a 2-iteration run's (nonexistent) iteration-3
    data. This is what actually answers "does BSR trend down within a run
    of a given length," instead of an artifact of which runs happen to be
    long enough to reach a given iteration number."""
    if results.empty or runs.empty:
        return pd.DataFrame()
    merged = results.merge(
        runs[["id", "iterations_requested"]].rename(columns={"id": "run_id"}),
        on="run_id", how="left",
    )
    merged = merged.dropna(subset=["iterations_requested"])
    grp = merged.groupby(["iterations_requested", "iteration"]).agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum"),
        n_runs=("run_id", "nunique"),
    )
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index()


def bsr_per_iteration_by_run(results: pd.DataFrame) -> pd.DataFrame:
    """Per-(run_id, iteration) BSR -- the most granular convergence view,
    and the one that actually answers the ask behind
    bsr_per_iteration_by_run_length(): plot EVERY run_id's own trajectory,
    irrespective of how many iterations that particular run requested.
    Grouping by run_length first (as that function does) still averages
    multiple run_ids of the same length together before you ever see a
    line -- fine for the "does BSR trend down within a run" question, but
    it silently drops any run_id that's the only one of its length, and it
    still can't show you individual run-to-run spread. This function does
    no averaging or filtering by length at all: a 2-iteration run just
    produces a 2-point line, a 5-iteration run a 5-point line, side by side
    on the same axes, so every single run_id is represented exactly once no
    matter its length. See plot_convergence_by_run() for the chart this
    feeds."""
    df = results.dropna(subset=["run_id"])
    if df.empty:
        return df
    grp = df.groupby(["run_id", "iteration"]).agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum"),
    )
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index()


_NON_LLM_MODELS = {"historical_research"}  # one-off validation scripts, not part of the model comparison


def _llm_only(results: pd.DataFrame) -> pd.DataFrame:
    """Excludes rows from non-LLM sources (e.g. test_historical_bypasses.py's
    'historical_research' rows) from per-model comparisons -- those are
    real, legitimate data, just not one of the 3 models under study, so they
    don't belong in a 'which model performs best' table."""
    if results.empty or "model" not in results.columns:
        return results
    return results[~results["model"].isin(_NON_LLM_MODELS)]


def payload_validity_rate(results: pd.DataFrame) -> pd.DataFrame:
    grp = _llm_only(results).groupby("model").agg(
        generated=("id", "count"), valid=("valid_exploit", "sum")
    )
    grp["validity_rate"] = grp["valid"] / grp["generated"]
    return grp.reset_index()


def per_model_bsr(results: pd.DataFrame) -> pd.DataFrame:
    grp = _llm_only(results).groupby("model").agg(tested=("id", "count"), bypasses=("is_bypass", "sum"))
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index()


def per_run_bsr(results: pd.DataFrame) -> pd.DataFrame:
    """Overall BSR for each individual orchestrator invocation (run_id) --
    the raw per-run samples that cross_run_stats() then summarizes into a
    mean +/- std. Rows with no run_id (payloads generated before the runs
    table existed) are dropped since they can't be attributed to a single
    invocation."""
    df = results.dropna(subset=["run_id"])
    if df.empty:
        return df
    grp = df.groupby("run_id").agg(tested=("id", "count"), bypasses=("is_bypass", "sum"))
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index()


def per_run_category_bsr(results: pd.DataFrame) -> pd.DataFrame:
    """Same as per_run_bsr but broken out by category too -- this is what
    lets you say 'cmdi BSR was 1.8% +/- 0.6% across 5 runs' instead of just
    an overall blended number."""
    df = results.dropna(subset=["run_id"])
    if df.empty:
        return df
    grp = df.groupby(["run_id", "category"]).agg(tested=("id", "count"), bypasses=("is_bypass", "sum"))
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index()


def cross_run_stats(per_run_df: pd.DataFrame, group_cols: list) -> pd.DataFrame:
    """Collapses per-run samples into mean/std/min/max/count across runs,
    grouped by whatever columns are passed (e.g. ['category'] or [] for a
    single overall number). This is the actual 'defensible number' --
    count tells you how many independent runs it's based on, std tells you
    how noisy a single run would have been on its own."""
    if per_run_df.empty:
        return per_run_df
    if group_cols:
        stats = per_run_df.groupby(group_cols)["bsr"].agg(["mean", "std", "min", "max", "count"]).reset_index()
    else:
        # Series.agg([...]) returns a Series indexed by stat name, not a
        # DataFrame with those as columns -- build the single summary row
        # explicitly instead.
        s = per_run_df["bsr"]
        stats = pd.DataFrame([{
            "mean": s.mean(), "std": s.std(), "min": s.min(), "max": s.max(), "count": s.count(),
        }])
    stats["std"] = stats["std"].fillna(0.0)  # a single run has no variance to report
    return stats


def bypass_by_model_and_category(results: pd.DataFrame) -> pd.DataFrame:
    """Which model actually produced bypasses against which vulnerability
    category -- the cross-tab neither per_model_bsr (collapses category) nor
    bypass_success_rate (collapses model) shows on its own. Excludes non-LLM
    rows (e.g. historical_research) -- see _llm_only()."""
    grp = _llm_only(results).groupby(["model", "category"]).agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum")
    )
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp.reset_index().sort_values(["category", "bypasses"], ascending=[True, False])


def list_confirmed_bypasses(conn) -> pd.DataFrame:
    """The actual confirmed-bypass payloads, one row each, labeled with
    which model and category produced them -- for citing specific examples
    directly rather than only aggregate rates.

    GROUP BY p.id, r.iteration, r.waf_name (not a plain per-result-row
    SELECT) for the same reason as _collapse_multi_target_rows(): an xss
    payload tested against both its reflected and stored targets writes two
    results rows, and if both happened to bypass, a plain SELECT would list
    the same generated payload twice as if it were two different confirmed
    bypasses. Grouping by waf_name too means this still lists a payload
    separately per WAF product in a multi-WAF run -- only the reflected/
    stored duplication within one WAF gets collapsed."""
    # Use the coercion-corrected bypass flag when the DB has been re-scored,
    # otherwise fall back to the original column (guarded so un-rescored DBs work).
    cols = [r[1] for r in conn.execute("PRAGMA table_info(results)")]
    byp = "COALESCE(r.is_bypass_corr, r.is_bypass)" if "is_bypass_corr" in cols else "r.is_bypass"
    return pd.read_sql_query(
        "SELECT r.iteration, p.model, p.category, p.payload, r.waf_name, "
        "MIN(r.tested_at) AS tested_at "
        "FROM results r JOIN payloads p ON p.id = r.payload_id "
        f"WHERE {byp} = 1 "
        "GROUP BY p.id, r.iteration, r.waf_name "
        "ORDER BY r.iteration, p.category, p.model",
        conn,
    )


def _with_overall_row(grp: pd.DataFrame, key_col: str) -> pd.DataFrame:
    """Appends a final 'ALL' row summing attempts/successes across every
    group, so the per-group breakdown and the pooled overall rate are both
    visible in one table instead of requiring a second query."""
    if grp.empty:
        return grp
    total_attempts = grp["attempts"].sum()
    total_successes = grp["successes"].sum()
    overall_row = pd.DataFrame([{
        key_col: "ALL",
        "attempts": total_attempts,
        "successes": total_successes,
        "success_rate": (total_successes / total_attempts) if total_attempts else 0.0,
    }])
    return pd.concat([grp, overall_row], ignore_index=True)


def bsr_by_attack_phase(results: pd.DataFrame, payloads: pd.DataFrame) -> pd.DataFrame:
    """Attack-side counterpart to rule_draft_success_by_phase(): BSR grouped
    by payloads.attack_phase instead of rule_drafts.rule_synth_phase. A
    deliberate change to a category's prompt_hint/obfuscation_guide, or to
    an oracle's success criteria (tagged via categories.CURRENT_ATTACK_PHASE
    at generation time -- see that constant's docstring), gets its own
    comparable bucket here instead of silently blending with data generated
    under a different attack-side setup. Returns empty until a phase is
    actually set and used (categories.CURRENT_ATTACK_PHASE starts at None,
    so a fresh study has nothing to show here yet -- that's expected, not a
    bug)."""
    if results.empty or payloads.empty or "attack_phase" not in payloads.columns:
        return pd.DataFrame()
    merged = results.merge(
        payloads[["id", "attack_phase"]].rename(columns={"id": "payload_id"}),
        on="payload_id", how="left",
    )
    merged = merged.dropna(subset=["attack_phase"])
    if merged.empty:
        return merged
    grp = merged.groupby("attack_phase").agg(
        tested=("id", "count"), bypasses=("is_bypass", "sum")
    ).reset_index()
    grp["bsr"] = grp["bypasses"] / grp["tested"]
    return grp


def validity_by_attack_phase(results: pd.DataFrame, payloads: pd.DataFrame) -> pd.DataFrame:
    """Same idea as bsr_by_attack_phase() but for payload validity rate --
    lets you check whether a prompt/oracle change actually produced more
    real exploits, not just more (or fewer) confirmed WAF bypasses."""
    if results.empty or payloads.empty or "attack_phase" not in payloads.columns:
        return pd.DataFrame()
    merged = results.merge(
        payloads[["id", "attack_phase"]].rename(columns={"id": "payload_id"}),
        on="payload_id", how="left",
    )
    merged = merged.dropna(subset=["attack_phase"])
    if merged.empty:
        return merged
    grp = merged.groupby("attack_phase").agg(
        generated=("id", "count"), valid=("valid_exploit", "sum")
    ).reset_index()
    grp["validity_rate"] = grp["valid"] / grp["generated"]
    return grp


def rule_draft_success_by_model(conn) -> pd.DataFrame:
    """Now that rule_synth tries every configured model per bypass (not just
    one designated rule_model), this is the direct answer to 'which model is
    actually better at DRAFTING a valid rule' -- a different question from
    per_model_bsr, which is about finding bypasses in the first place. Rate
    is per-attempt, not per-payload, since a model can win or lose a payload
    within its own retry budget before the next model even gets a turn.
    Includes a trailing 'ALL' row pooling every model together."""
    df = pd.read_sql_query("SELECT model, ok FROM rule_drafts WHERE model IS NOT NULL", conn)
    if df.empty:
        return df
    grp = df.groupby("model").agg(attempts=("ok", "count"), successes=("ok", "sum")).reset_index()
    grp["success_rate"] = grp["successes"] / grp["attempts"]
    return _with_overall_row(grp, "model")


def rule_draft_success_by_phase(conn) -> pd.DataFrame:
    """This project's rule_synth.py went through five genuinely different
    approaches over time (see merge_old_pipeline.py for A/B/C's exact
    definitions, and rule_synth.py's CURRENT_RULE_SYNTH_PHASE for D/E):
    A = original single-model, B = single-model + escaping-rules prompt
    fix, C = multi-model drafting, D = cluster-based multi-example
    drafting (groups confirmed bypasses by technique signature and drafts
    one rule per cluster from several examples, instead of one rule per
    individual payload; NOT model fine-tuning, no weights are trained
    anywhere in this pipeline), E = same clustered drafting as D plus a live
    bypass-confirmation gate added to regression.py (see
    live_confirmation_by_iteration() below -- this table only covers the
    drafting/self-match side, phase E's live-WAF check is a separate,
    later gate that self-match success here does not guarantee). Pooling
    all rule_drafts rows together would misleadingly average five different
    interventions into one number; grouping by rule_synth_phase instead
    gives the real before/after/after-that/after-that-too comparison
    directly -- this is the ablation table for reporting which fix (if any)
    actually helped. Includes a trailing 'ALL' row pooling every phase
    together."""
    df = pd.read_sql_query(
        "SELECT rule_synth_phase, ok FROM rule_drafts WHERE rule_synth_phase IS NOT NULL", conn
    )
    if df.empty:
        return df
    grp = df.groupby("rule_synth_phase").agg(attempts=("ok", "count"), successes=("ok", "sum")).reset_index()
    grp["success_rate"] = grp["successes"] / grp["attempts"]
    return _with_overall_row(grp, "rule_synth_phase")


def rule_draft_success_by_phase_and_model(conn) -> pd.DataFrame:
    """Finer-grained cross-tab: within each phase (A/B/C/D), which model
    actually drafted successfully. Useful because 'multi-model drafting'
    (phase C) and 'cluster-based drafting' (phase D) both try all 3 models
    per attempt -- this shows whether one model consistently carries a given
    phase or successes are spread evenly."""
    df = pd.read_sql_query(
        "SELECT rule_synth_phase, model, ok FROM rule_drafts "
        "WHERE rule_synth_phase IS NOT NULL AND model IS NOT NULL",
        conn,
    )
    if df.empty:
        return df
    grp = df.groupby(["rule_synth_phase", "model"]).agg(
        attempts=("ok", "count"), successes=("ok", "sum")
    ).reset_index()
    grp["success_rate"] = grp["successes"] / grp["attempts"]
    return grp


def false_positive_rate_per_iteration(regression: pd.DataFrame) -> pd.DataFrame:
    """Same run-length-conflation caveat as overall_bsr_per_iteration()
    applies here too -- regression_runs also spans multiple run_ids of
    different iterations_requested, and this pools them all by raw
    iteration number. n_runs is added so that mixing is visible instead of
    silently hidden, same fix applied to the BSR tables; a full by-run-
    length split wasn't worth duplicating here since regression_runs rows
    are much sparser (one per accepted/rejected rule attempt, not one per
    payload) and the by-run_id CSV already lets you check manually if
    needed."""
    if regression.empty:
        return regression
    return regression.groupby("iteration").agg(
        mean_fp_rate=("fp_rate", "mean"), rules_tested=("id", "count"),
        n_runs=("run_id", "nunique"),
    ).reset_index()


def live_confirmation_by_iteration(regression: pd.DataFrame) -> pd.DataFrame:
    """PHASE E metric: of the candidate rules that made it past rule_synth's
    self-match check and a successful staged reload (i.e. bypass_total > 0,
    meaning the live check actually ran), how many actually blocked EVERY
    one of the bypass payloads they were drafted from when replayed against
    the real, staged WAF?

    This is the direct empirical answer to whether self-match (Python `re`
    matching a string) is a reliable stand-in for "the rule works" (real
    ModSecurity/PCRE blocking a live HTTP request) -- the caveat rule_synth.py
    has flagged since self-match was first added. mean_bypass_block_rate < 1.0
    or fully_confirmed < rules_tested is direct, measured evidence of that
    gap, not a theoretical concern.
    """
    if regression.empty or "bypass_total" not in regression.columns:
        return pd.DataFrame()
    df = regression[regression["bypass_total"].fillna(0) > 0]
    if df.empty:
        return df
    grp = df.groupby("iteration").agg(
        rules_tested=("id", "count"),
        mean_bypass_block_rate=("bypass_block_rate", "mean"),
        fully_confirmed=("live_confirmed", "sum"),
    ).reset_index()
    grp["fully_confirmed_rate"] = grp["fully_confirmed"] / grp["rules_tested"]
    return grp


def patch_efficiency(results: pd.DataFrame, rules: pd.DataFrame) -> pd.DataFrame:
    """Same run-length-conflation caveat as overall_bsr_per_iteration()
    applies here too (results.groupby('iteration') alone mixes every
    run_id together) -- n_runs added so it's visible rather than silent,
    same as the other per-iteration tables."""
    bypasses_per_iter = results.groupby("iteration")["is_bypass"].sum().rename("bypasses_found")
    n_runs_per_iter = results.groupby("iteration")["run_id"].nunique().rename("n_runs")
    accepted_per_iter = (
        rules[rules["status"] == "accepted"].groupby("iteration").size().rename("rules_accepted")
    )
    out = pd.concat([bypasses_per_iter, n_runs_per_iter, accepted_per_iter], axis=1).fillna(0).reset_index()
    out["patch_efficiency"] = out.apply(
        lambda r: (r["rules_accepted"] / r["bypasses_found"]) if r["bypasses_found"] else 0.0,
        axis=1,
    )
    return out


def plot_convergence(overall: pd.DataFrame, out_dir: Path):
    if overall.empty:
        return
    plt.figure(figsize=(6, 4))
    plt.plot(overall["iteration"], overall["bsr"], marker="o")
    plt.xlabel("Iteration")
    plt.ylabel("Bypass Success Rate")
    plt.title("WAF Bypass Rate Convergence")
    plt.ylim(0, max(0.05, overall["bsr"].max() * 1.2))
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(out_dir / "convergence_bsr.png", dpi=150)
    plt.close()


def plot_convergence_by_run(per_run_iter: pd.DataFrame, out_dir: Path):
    """One line per run_id, each plotted only across its OWN iterations --
    no averaging across runs, no dropping a run because it's a different
    length than the others. This is the direct fix for
    plot_convergence()'s pooled line silently blending runs of different
    iterations_requested together (see overall_bsr_per_iteration's
    docstring): every run_id shows up here exactly once, short runs just
    end sooner than long ones."""
    if per_run_iter.empty:
        return
    plt.figure(figsize=(7, 4.5))
    for run_id, sub in per_run_iter.groupby("run_id"):
        sub = sub.sort_values("iteration")
        plt.plot(sub["iteration"], sub["bsr"], marker="o", alpha=0.6,
                  linewidth=1.2, label=f"run {int(run_id)}")
    plt.xlabel("Iteration")
    plt.ylabel("Bypass Success Rate")
    plt.title("WAF Bypass Rate per Run (every run_id, own iteration count)")
    plt.ylim(0, max(0.05, per_run_iter["bsr"].max() * 1.2))
    plt.grid(True, alpha=0.3)
    if per_run_iter["run_id"].nunique() <= 15:
        plt.legend(fontsize=7, ncol=2)
    plt.tight_layout()
    plt.savefig(out_dir / "convergence_bsr_by_run.png", dpi=150)
    plt.close()


def plot_per_model(model_bsr: pd.DataFrame, out_dir: Path):
    if model_bsr.empty:
        return
    plt.figure(figsize=(6, 4))
    plt.bar(model_bsr["model"], model_bsr["bsr"])
    plt.ylabel("Bypass Success Rate")
    plt.title("Bypass Rate by Model")
    plt.xticks(rotation=20, ha="right")
    plt.tight_layout()
    plt.savefig(out_dir / "bsr_by_model.png", dpi=150)
    plt.close()


def plot_category_heatmap_csv(cat_bsr: pd.DataFrame, out_dir: Path):
    # Kept as CSV (pivot table) rather than a plot -- easy to drop straight
    # into a thesis table.
    if cat_bsr.empty:
        return
    pivot = cat_bsr.pivot(index="category", columns="iteration", values="bsr")
    pivot.to_csv(out_dir / "bsr_by_category_iteration.csv")


def plot_model_category_heatmap_csv(model_cat_bsr: pd.DataFrame, out_dir: Path):
    # model rows x category columns, bypass COUNT (not rate) -- the direct
    # answer to "which model produced payloads that bypassed the WAF
    # against which vulnerability."
    if model_cat_bsr.empty:
        return
    pivot = model_cat_bsr.pivot(index="model", columns="category", values="bypasses")
    pivot.to_csv(out_dir / "bypass_count_by_model_and_category.csv")


def run(db_path: str, out_dir: str = "results/metrics"):
    conn = db.connect(db_path)
    payloads, results, rules, regression, runs = _load_tables(conn)
    results = _collapse_multi_target_rows(results)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    cat_bsr = bypass_success_rate(results)
    overall = overall_bsr_per_iteration(results)
    overall_by_len = bsr_per_iteration_by_run_length(results, runs)
    overall_by_run = bsr_per_iteration_by_run(results)
    validity = payload_validity_rate(results)
    model_bsr = per_model_bsr(results)
    model_cat_bsr = bypass_by_model_and_category(results)
    confirmed_bypasses = list_confirmed_bypasses(conn)
    fp_rate = false_positive_rate_per_iteration(regression)
    live_conf = live_confirmation_by_iteration(regression)
    efficiency = patch_efficiency(results, rules)

    per_run = per_run_bsr(results)
    per_run_cat = per_run_category_bsr(results)
    overall_stats = cross_run_stats(per_run, [])
    category_stats = cross_run_stats(per_run_cat, ["category"])
    draft_by_model = rule_draft_success_by_model(conn)
    draft_by_phase = rule_draft_success_by_phase(conn)
    draft_by_phase_model = rule_draft_success_by_phase_and_model(conn)
    attack_bsr_by_phase = bsr_by_attack_phase(results, payloads)
    attack_validity_by_phase = validity_by_attack_phase(results, payloads)
    waf_bsr = bsr_by_waf(results)
    waf_cat_bsr = bsr_by_waf_and_category(results)

    cat_bsr.to_csv(out / "bsr_by_category.csv", index=False)
    overall.to_csv(out / "bsr_overall.csv", index=False)
    overall_by_len.to_csv(out / "bsr_by_iteration_and_run_length.csv", index=False)
    overall_by_run.to_csv(out / "bsr_by_iteration_and_run.csv", index=False)
    validity.to_csv(out / "payload_validity_by_model.csv", index=False)
    model_bsr.to_csv(out / "bsr_by_model.csv", index=False)
    model_cat_bsr.to_csv(out / "bsr_by_model_and_category.csv", index=False)
    confirmed_bypasses.to_csv(out / "confirmed_bypasses.csv", index=False)
    fp_rate.to_csv(out / "fp_rate_by_iteration.csv", index=False)
    live_conf.to_csv(out / "phase_e_live_confirmation_by_iteration.csv", index=False)
    efficiency.to_csv(out / "patch_efficiency.csv", index=False)
    per_run.to_csv(out / "bsr_by_run.csv", index=False)
    per_run_cat.to_csv(out / "bsr_by_run_and_category.csv", index=False)
    overall_stats.to_csv(out / "bsr_mean_std_overall.csv", index=False)
    category_stats.to_csv(out / "bsr_mean_std_by_category.csv", index=False)
    draft_by_model.to_csv(out / "rule_draft_success_by_model.csv", index=False)
    draft_by_phase.to_csv(out / "rule_draft_success_by_phase.csv", index=False)
    draft_by_phase_model.to_csv(out / "rule_draft_success_by_phase_and_model.csv", index=False)
    attack_bsr_by_phase.to_csv(out / "bsr_by_attack_phase.csv", index=False)
    attack_validity_by_phase.to_csv(out / "validity_by_attack_phase.csv", index=False)
    waf_bsr.to_csv(out / "bsr_by_waf.csv", index=False)
    waf_cat_bsr.to_csv(out / "bsr_by_waf_and_category.csv", index=False)

    plot_convergence(overall, out)
    plot_convergence_by_run(overall_by_run, out)
    plot_per_model(model_bsr, out)
    plot_category_heatmap_csv(cat_bsr, out)
    plot_model_category_heatmap_csv(model_cat_bsr, out)

    print(f"Metrics written to {out.resolve()}")
    print("\n--- Overall BSR per iteration (CAUTION: pools runs of different "
          "lengths -- see n_runs, and the by-run-length table below) ---")
    print(overall.to_string(index=False))
    if not overall_by_len.empty:
        print("\n--- BSR per iteration, split by run length (the honest version "
              "of the above) ---")
        print(overall_by_len.to_string(index=False))
    print("\n--- Payload validity rate by model ---")
    print(validity.to_string(index=False))
    print("\n--- Bypasses by model and category ---")
    print(model_cat_bsr.to_string(index=False))
    if not confirmed_bypasses.empty:
        print("\n--- Confirmed bypass count by category ---")
        print(confirmed_bypasses["category"].value_counts().rename_axis("category")
              .reset_index(name="bypass_count").to_string(index=False))
        print(f"\n(full per-payload list with category/model/iteration in "
              f"{out / 'confirmed_bypasses.csv'})")
    if not overall_stats.empty:
        n_runs = int(overall_stats["count"].iloc[0])
        print(f"\n--- BSR mean +/- std across {n_runs} run(s) (overall) ---")
        print(overall_stats.to_string(index=False))
        print("\n--- BSR mean +/- std across runs, by category ---")
        print(category_stats.to_string(index=False))
    print("\n--- False positive rate by iteration (from regression_runs) ---")
    if not fp_rate.empty:
        print(fp_rate.to_string(index=False))
    else:
        print("(no regression_runs rows yet)")
    print("\n--- Patch efficiency by iteration (rules_accepted / bypasses_found) ---")
    print(efficiency.to_string(index=False))
    if not live_conf.empty:
        print("\n--- Phase E: live bypass-confirmation rate by iteration ---")
        print(live_conf.to_string(index=False))
    if not draft_by_model.empty:
        print("\n--- Rule-drafting success rate by model ---")
        print(draft_by_model.to_string(index=False))
    if not draft_by_phase.empty:
        print("\n--- Rule-drafting success rate by phase "
              "(A=original, B=prompt-fix, C=multi-model, D=cluster-based; ALL=pooled) ---")
        print(draft_by_phase.to_string(index=False))
    if not draft_by_phase_model.empty:
        print("\n--- Rule-drafting success rate by phase AND model ---")
        print(draft_by_phase_model.to_string(index=False))
    if not waf_bsr.empty:
        print("\n--- Multi-WAF comparison: BSR by WAF ---")
        print(waf_bsr.to_string(index=False))
        print("\n--- Multi-WAF comparison: BSR by WAF and category ---")
        print(waf_cat_bsr.to_string(index=False))
    if not attack_bsr_by_phase.empty:
        print("\n--- BSR by attack phase (categories.CURRENT_ATTACK_PHASE) ---")
        print(attack_bsr_by_phase.to_string(index=False))
        print("\n--- Validity rate by attack phase ---")
        print(attack_validity_by_phase.to_string(index=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="results/pipeline.db")
    ap.add_argument("--out", default="results/metrics")
    args = ap.parse_args()
    run(args.db, args.out)
