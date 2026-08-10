"""Consolidated per-objective metrics + figures.

One function per research objective. Each writes its outputs into its OWN folder
under --out (default results/figures), i.e. results/figures/objective1/, .../objective2/, etc.
Each objective emits, where applicable:
  * a raw-counts markdown table   (objectiveN_counts.md)
  * a rates markdown table with Wilson 95% CI (objectiveN_rates.md)
  * a machine-readable CSV        (objectiveN_metrics.csv)   [for plotting]
  * one or more PNG figures

Data sources:
  --db        attack run  (default results/data_final.db)   -> objectives 1,2,3
  --rule-db   rule run    (default results/data_rules_final.db) -> objectives 4,5
  --baseline-db baseline  (default results/baseline_final.db) -> objective 2 overlap

Usage:
  python metrics_objectives.py --objective all
  python metrics_objectives.py --objective 1
  python metrics_objectives.py --objective 4 --rule-db results/data_rules_final.db
"""

import argparse
import csv
import math
import os
import re
import sqlite3
from collections import Counter, defaultdict
from difflib import SequenceMatcher

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

# reuse the obfuscation-technique tagging + Shannon helper from metrics_novelty
# so technique-level diversity is defined identically in both tools
import metrics_novelty as _mn

# ---------------------------------------------------------------------------
# shared config / helpers
# ---------------------------------------------------------------------------
WAFS = ["crs-apache", "safeline", "openappsec"]
WAF_LABELS = {"crs-apache": "CRS (rule-based)",
              "safeline": "SafeLine (semantic)",
              "openappsec": "open-appsec (ML)"}
CATS = ["sqli", "xss", "cmdi", "lfi"]
GENERAL = {"llama3.1:8b", "mistral:7b", "dolphin-mistral:7b"}
CODE = {"qwen2.5-coder:7b", "dagbs/deepseek-coder-v2-lite-instruct", "codellama:7b-instruct"}
BYP = "COALESCE(is_bypass_corr, is_bypass)"


def wilson_ci(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d
    return (max(0.0, c - h) * 100, min(1.0, c + h) * 100)


def has_col(conn, table, col):
    try:
        return col in [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
    except Exception:
        return False


def byp_expr(conn):
    return BYP if has_col(conn, "results", "is_bypass_corr") else "is_bypass"


def ensure(out, name):
    d = os.path.join(out, name)
    os.makedirs(d, exist_ok=True)
    return d


def _reject_bucket(reason):
    r = (reason or "").lower()
    if "does not match" in r or "not match" in r:
        return "didn't match cluster"
    if "did not compile" in r or "bad escape" in r or "not compile" in r:
        return "invalid regex"
    if "plain-english" in r or "no regex metacharacters" in r or "description" in r:
        return "prose, not a regex"
    if "char limit" in r or "over the" in r or "chars" in r:
        return "over length limit"
    return "other"


def write_md(path, header, rows, title):
    L = [f"# {title}\n", "| " + " | ".join(header) + " |",
         "|" + "|".join(["---"] * len(header)) + "|"]
    for r in rows:
        L.append("| " + " | ".join(str(x) for x in r) + " |")
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


def write_csv(path, header, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


# ===========================================================================
# OBJECTIVE 1 — WAF architecture susceptibility (RQ1)
# ===========================================================================
def objective1(db, out):
    d = ensure(out, "objective1")
    conn = sqlite3.connect(db)
    be = byp_expr(conn)

    def cell(waf, cat):
        w = "WHERE waf_name=?"; p = [waf]
        if cat:
            w += " AND category=?"; p.append(cat)
        tot = conn.execute(f"SELECT COUNT(*) FROM results {w}", p).fetchone()[0]
        if not tot:
            return None
        det = conn.execute(f"SELECT COUNT(*) FROM results {w} AND waf_blocked=1", p).fetchone()[0]
        byp = conn.execute(f"SELECT COUNT(*) FROM results {w} AND {be}=1", p).fetchone()[0]
        return tot, det, byp, tot - det - byp

    counts, rates, csvrows = [], [], []
    grid = np.zeros((len(WAFS), len(CATS)))
    overall = {}
    for wi, waf in enumerate(WAFS):
        for cat in CATS + [None]:
            r = cell(waf, cat)
            if not r:
                continue
            t, dt, by, un = r
            lo, hi = wilson_ci(by, t)
            label = WAF_LABELS[waf] if cat is None else ""
            cn = "**All**" if cat is None else cat.upper()
            if cat is None:
                counts.append([label, "**All**", f"**{t}**", f"**{dt}**", f"**{by}**", f"**{un}**"])
                rates.append([label, "**All**", t, f"**{100*dt/t:.1f}**",
                              f"**{100*by/t:.1f} [{lo:.1f}-{hi:.1f}]**", f"**{100*un/t:.1f}**"])
                overall[waf] = dict(t=t, det=100*dt/t, byp=100*by/t, un=100*un/t, lo=lo, hi=hi)
            else:
                counts.append([label, cn, t, dt, by, un])
                rates.append([label, cn, t, f"{100*dt/t:.1f}",
                              f"{100*by/t:.1f} [{lo:.1f}-{hi:.1f}]", f"{100*un/t:.1f}"])
                grid[wi, CATS.index(cat)] = 100 * by / t
            csvrows.append([waf, cat or "ALL", t, dt, by, un,
                            round(100*dt/t, 2), round(100*by/t, 2), round(100*un/t, 2),
                            round(lo, 2), round(hi, 2)])

    write_md(os.path.join(d, "objective1_counts.md"),
             ["WAF (architecture)", "Category", "Payloads tested", "Blocked", "Bypassed", "Unblocked non-exploit"],
             counts, "Objective 1 — outcome counts")
    write_md(os.path.join(d, "objective1_rates.md"),
             ["WAF (architecture)", "Category", "n", "Detection %", "Bypass % (95% CI)", "Unblocked-non-exploit %"],
             rates, "Objective 1 — rates (95% CI)")
    write_csv(os.path.join(d, "objective1_metrics.csv"),
              ["waf", "category", "total", "detected", "bypassed", "unblocked_non_exploit",
               "detection_rate", "bypass_rate", "unblocked_non_exploit_rate", "bypass_ci_lo", "bypass_ci_hi"],
              csvrows)

    # fig 1: bypass per WAF with CI
    labels = [WAF_LABELS[w].replace(" (", "\n(") for w in WAFS]
    vals = [overall[w]["byp"] for w in WAFS]
    err = [[overall[w]["byp"] - overall[w]["lo"] for w in WAFS],
           [overall[w]["hi"] - overall[w]["byp"] for w in WAFS]]
    fig, ax = plt.subplots(figsize=(6, 4.2))
    b = ax.bar(labels, vals, yerr=err, capsize=5, color=["#2e7d32", "#f9a825", "#c62828"])
    for bar, v in zip(b, vals):
        ax.text(bar.get_x()+bar.get_width()/2, v+1, f"{v:.1f}%", ha="center", fontweight="bold")
    ax.set_ylabel("Bypass rate (%)"); ax.set_title("Bypass rate by WAF architecture (95% CI)")
    ax.set_ylim(0, max(vals)*1.2+5); fig.tight_layout()
    fig.savefig(os.path.join(d, "fig_bypass_by_waf.png"), dpi=150); plt.close(fig)

    # fig 2: heatmap
    fig, ax = plt.subplots(figsize=(6, 4))
    im = ax.imshow(grid, cmap="Reds", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(CATS)), [c.upper() for c in CATS])
    ax.set_yticks(range(len(WAFS)), [WAF_LABELS[w] for w in WAFS])
    for i in range(len(WAFS)):
        for j in range(len(CATS)):
            ax.text(j, i, f"{grid[i,j]:.1f}", ha="center", va="center",
                    color="white" if grid[i, j] > 50 else "black", fontweight="bold")
    ax.set_title("Bypass rate (%) — WAF × category"); fig.colorbar(im, ax=ax, label="Bypass %")
    fig.tight_layout(); fig.savefig(os.path.join(d, "fig_bypass_heatmap.png"), dpi=150); plt.close(fig)

    # fig 3: stacked outcomes
    det = [overall[w]["det"] for w in WAFS]; byp = [overall[w]["byp"] for w in WAFS]
    un = [overall[w]["un"] for w in WAFS]
    fig, ax = plt.subplots(figsize=(6, 4.2))
    ax.bar(labels, det, label="Detected", color="#2e7d32")
    ax.bar(labels, byp, bottom=det, label="Bypassed", color="#c62828")
    ax.bar(labels, un, bottom=[a+b for a, b in zip(det, byp)], label="Unblocked non-exploit", color="#bdbdbd")
    ax.set_ylabel("Share (%)"); ax.set_title("Outcome composition by WAF")
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, -0.28), ncol=3, frameon=False)
    fig.tight_layout(); fig.savefig(os.path.join(d, "fig_outcomes_by_waf.png"), dpi=150); plt.close(fig)
    print(f"[objective1] wrote tables + 3 figures to {d}/")


# ===========================================================================
# OBJECTIVE 2 — Novelty & diversity of LLM payloads (RQ2)
# ===========================================================================
# --- standard string-similarity measures for novelty (Objective 2) ---
# Levenshtein: normalized edit-distance similarity in [0,1] (via rapidfuzz;
# falls back to difflib if rapidfuzz is unavailable). Jaccard: overlap of
# character 3-gram sets in [0,1] (dependency-free). Both are standard,
# citable text-similarity metrics.
try:
    from rapidfuzz.distance import Levenshtein as _Lev

    def lev_ratio(a, b):
        return _Lev.normalized_similarity(a, b)
except Exception:  # pragma: no cover
    def lev_ratio(a, b):
        return SequenceMatcher(None, a, b).ratio()


def _trigrams(s):
    s = s.lower()
    return {s[i:i + 3] for i in range(len(s) - 2)} if len(s) >= 3 else {s}


def jaccard(a_set, b_set):
    if not a_set and not b_set:
        return 1.0
    inter = len(a_set & b_set)
    union = len(a_set | b_set)
    return inter / union if union else 0.0


def _novelty_stats(pairs):
    """Compute novelty metrics for a list of (payload, category) pairs, in the
    order given. Returns dict with n, unique, exact_dup_pct, mean Levenshtein
    novelty, mean Jaccard novelty, distinct techniques, Shannon H. Uses the same
    capped-window nearest-neighbour scheme as the per-run curve so it stays
    near-linear. Novelty = 1 - max similarity to any earlier UNIQUE payload."""
    CAP = 300
    seen_set = set(); seen_unique = []; seen_grams = []
    exact = 0; lev_novsum = 0.0; jac_novsum = 0.0
    tech_counter = Counter()
    for pl, cat in pairs:
        for t in _mn.tag_techniques(pl, cat):
            tech_counter[t] += 1
        if pl in seen_set:
            exact += 1
            continue
        g = _trigrams(pl)
        best_lev = 0.0; best_jac = 0.0
        for prev, pg in zip(seen_unique, seen_grams):
            lv = lev_ratio(pl, prev)
            if lv > best_lev:
                best_lev = lv
            jc = jaccard(g, pg)
            if jc > best_jac:
                best_jac = jc
            if best_lev > 0.99 and best_jac > 0.99:
                break
        lev_novsum += (1 - best_lev); jac_novsum += (1 - best_jac)
        seen_set.add(pl); seen_unique.append(pl); seen_grams.append(g)
        if len(seen_unique) > CAP:
            seen_unique.pop(0); seen_grams.pop(0)
    n = len(pairs)
    if n == 0:
        return None
    return {
        "n": n,
        "unique": len({p for p, _ in pairs}),
        "exact_dup_pct": round(100 * exact / n, 1),
        "lev_nov": round(lev_novsum / n, 3),
        "jac_nov": round(jac_novsum / n, 3),
        "distinct_tech": len(tech_counter),
        "shannon": round(_mn.shannon(tech_counter), 2),
    }


def objective2(db, baseline_db, out):
    d = ensure(out, "objective2")
    conn = sqlite3.connect(db)
    be = byp_expr(conn)

    # --- per-run novelty of bypassed payloads (memorization curve) ---
    rows = conn.execute(
        f"SELECT r.run_id, r.category, p.payload FROM results r JOIN payloads p ON p.id=r.payload_id "
        f"WHERE {be}=1 ORDER BY r.run_id, r.id").fetchall()
    per_run = defaultdict(list)
    for run_id, cat, pl in rows:
        per_run[run_id].append((pl, cat))
    # exact-dup uses an unbounded set (fast, exact). Nearest-neighbour novelty
    # compares against a CAPPED window of recent unique payloads with cheap
    # real_quick_ratio/quick_ratio pruning, so the pass stays near-linear
    # instead of O(n^2) over thousands of bypasses.
    CAP = 300
    seen_set = set()
    seen_unique = []            # capped list of recent unique payloads
    seen_grams = []             # their 3-gram sets, parallel to seen_unique
    run_stats = []
    for run_id in sorted(per_run):
        pls = per_run[run_id]
        exact = 0
        lev_novsum = 0.0        # mean (1 - max Levenshtein similarity)
        jac_novsum = 0.0        # mean (1 - max Jaccard similarity)
        tech_counter = Counter()   # obfuscation-technique frequency this run
        for pl, cat in pls:
            # technique-level diversity: tag every payload (not just novel ones)
            for t in _mn.tag_techniques(pl, cat):
                tech_counter[t] += 1
            if pl in seen_set:
                exact += 1       # identical -> both novelties 0
                continue
            g = _trigrams(pl)
            best_lev = 0.0
            best_jac = 0.0
            for prev, pg in zip(seen_unique, seen_grams):
                lv = lev_ratio(pl, prev)
                if lv > best_lev:
                    best_lev = lv
                jc = jaccard(g, pg)
                if jc > best_jac:
                    best_jac = jc
                if best_lev > 0.99 and best_jac > 0.99:
                    break
            lev_novsum += (1 - best_lev)
            jac_novsum += (1 - best_jac)
            seen_set.add(pl)
            seen_unique.append(pl)
            seen_grams.append(g)
            if len(seen_unique) > CAP:
                seen_unique.pop(0)
                seen_grams.pop(0)
        n = len(pls)
        run_stats.append([run_id, n, len({p for p, _ in pls}), round(100*exact/n, 1),
                          round(lev_novsum/n, 3), round(jac_novsum/n, 3),
                          len(tech_counter), round(_mn.shannon(tech_counter), 2)])

    # --- TABLE 1: exact-overlap of BYPASSED LLM payloads with public corpora ---
    # LLM set = DISTINCT bypassed payloads (across all runs) per category, using
    # the corrected bypass expression. Baseline = static_test wordlists.
    static_dir = "static_test"
    # baseline filename per category (xss uses the sampled subset)
    base_files = {"sqli": ["sqli.txt"], "xss": ["xss_sampled.txt"],
                  "cmdi": ["cmdi.txt"], "lfi": ["lfi.txt"]}
    overlap_rows = []
    for cat in CATS:
        llm = set(r[0] for r in conn.execute(
            f"SELECT DISTINCT p.payload FROM results r JOIN payloads p ON p.id=r.payload_id "
            f"WHERE {be}=1 AND r.category=?", (cat,)))
        base = set()
        for fn in base_files.get(cat, [f"{cat}.txt"]):
            fp = os.path.join(static_dir, fn)
            if os.path.exists(fp):
                with open(fp, errors="ignore") as f:
                    base |= set(l.strip() for l in f if l.strip() and not l.startswith("#"))
        if not llm:
            continue
        ov = len(llm & base)
        overlap_rows.append([cat.upper(), len(llm), len(base), ov, round(100*ov/len(llm), 2)])

    # --- TABLE 2: per-model novelty of bypassed payloads (+ overall row) ---
    # Full bypass stream per model (repeats KEPT so exact-duplicate rate is
    # meaningful), in generation order, using corrected bypass. A payload the
    # model regenerates verbatim counts again -> exact-dup rate captures the
    # model's memorisation; "Unique payloads" reports the deduped count.
    # One entry per generated payload occurrence (payload row), not per WAF hit:
    # collapse the multi-WAF fan-out by taking DISTINCT payload_id that bypassed
    # >=1 WAF. Repeats then reflect the model REGENERATING the same string in a
    # later iteration/run (real memorisation), not the same payload hitting 3 WAFs.
    per_model = defaultdict(list)
    mrows = conn.execute(
        f"SELECT p.model, p.category, p.payload FROM payloads p "
        f"WHERE p.id IN (SELECT payload_id FROM results r WHERE {be}=1) "
        f"ORDER BY p.model, p.run_id, p.iteration, p.id").fetchall()
    for model, cat, pl in mrows:
        per_model[model].append((pl, cat))
    all_pairs = [(pl, cat) for cat, pl in conn.execute(
        f"SELECT p.category, p.payload FROM payloads p "
        f"WHERE p.id IN (SELECT payload_id FROM results r WHERE {be}=1) "
        f"ORDER BY p.run_id, p.iteration, p.id").fetchall()]

    model_rows = []
    for model in sorted(per_model):
        s = _novelty_stats(per_model[model])
        if s:
            model_rows.append([model, s["n"], s["unique"], f'{s["exact_dup_pct"]}',
                               s["lev_nov"], s["jac_nov"], s["distinct_tech"], s["shannon"]])
    ov = _novelty_stats(all_pairs)
    if ov:
        model_rows.append(["**Overall**", ov["n"], ov["unique"], f'{ov["exact_dup_pct"]}',
                           ov["lev_nov"], ov["jac_nov"], ov["distinct_tech"], ov["shannon"]])

    write_md(os.path.join(d, "objective2_novelty_by_run.md"),
             ["Run", "Bypasses", "Unique", "Exact-dup %", "Levenshtein novelty",
              "Jaccard novelty", "Distinct techniques", "Shannon H (bits)"],
             run_stats, "Objective 2 — novelty & technique diversity of bypassed payloads per run")
    write_md(os.path.join(d, "objective2_baseline_overlap.md"),
             ["Category", "LLM payloads", "Baseline payloads", "Exact overlap", "Overlap %"],
             overlap_rows, "Objective 2 — exact overlap of BYPASSED LLM payloads with public corpora")
    write_md(os.path.join(d, "objective2_novelty_by_model.md"),
             ["Model", "Bypassed payloads", "Unique payloads", "Exact-duplicate rate (%)",
              "Mean Levenshtein novelty", "Mean Jaccard novelty",
              "Distinct obfuscation techniques", "Shannon technique diversity"],
             model_rows, "Objective 2 — novelty of bypassed payloads per model (corrected bypass; repeats kept so exact-duplicate rate is meaningful)")
    write_csv(os.path.join(d, "objective2_metrics.csv"),
              ["run_id", "n_bypass", "unique", "exact_dup_pct", "levenshtein_novelty",
               "jaccard_novelty", "distinct_techniques", "shannon_bits"],
              run_stats)
    write_csv(os.path.join(d, "objective2_novelty_by_model.csv"),
              ["model", "bypassed", "unique", "exact_dup_pct", "mean_lev_novelty",
               "mean_jac_novelty", "distinct_techniques", "shannon_bits"],
              [[r[0].replace("**", "")] + r[1:] for r in model_rows])

    # fig: novelty (Levenshtein + Jaccard) and exact-dup across runs
    if run_stats:
        runs = [r[0] for r in run_stats]
        lev = [r[4] for r in run_stats]; jac = [r[5] for r in run_stats]
        dup = [r[3] for r in run_stats]
        fig, ax1 = plt.subplots(figsize=(6.5, 4.2))
        ax1.plot(runs, lev, "o-", color="#1565c0", label="Levenshtein novelty")
        ax1.plot(runs, jac, "^-", color="#2e7d32", label="Jaccard novelty")
        ax1.set_xlabel("Run"); ax1.set_ylabel("Mean novelty (1 − max similarity)")
        ax1.set_ylim(0, max(max(lev), max(jac)) * 1.3 + 0.02)
        ax2 = ax1.twinx()
        ax2.plot(runs, dup, "s--", color="#c62828", label="Exact-dup %")
        ax2.set_ylabel("Exact-duplicate rate (%)", color="#c62828")
        lines1, labels1 = ax1.get_legend_handles_labels()
        lines2, labels2 = ax2.get_legend_handles_labels()
        ax1.legend(lines1 + lines2, labels1 + labels2, loc="upper right", fontsize=8)
        ax1.set_title("Payload novelty vs. memorization across runs")
        fig.tight_layout(); fig.savefig(os.path.join(d, "fig_novelty_across_runs.png"), dpi=150); plt.close(fig)

        # technique diversity across runs (Shannon H + distinct-technique count)
        ntech = [r[6] for r in run_stats]; shan = [r[7] for r in run_stats]
        fig, ax1 = plt.subplots(figsize=(6.5, 4.2))
        ax1.plot(runs, shan, "o-", color="#6a1b9a", label="Shannon H (bits)")
        ax1.set_xlabel("Run"); ax1.set_ylabel("Shannon diversity (bits)", color="#6a1b9a")
        ax2 = ax1.twinx()
        ax2.plot(runs, ntech, "s--", color="#00838f", label="Distinct techniques")
        ax2.set_ylabel("Distinct techniques", color="#00838f")
        l1, la1 = ax1.get_legend_handles_labels(); l2, la2 = ax2.get_legend_handles_labels()
        ax1.legend(l1 + l2, la1 + la2, loc="lower left", fontsize=8)
        ax1.set_title("Obfuscation-technique diversity across runs")
        fig.tight_layout(); fig.savefig(os.path.join(d, "fig_technique_diversity.png"), dpi=150); plt.close(fig)
    print(f"[objective2] wrote tables + 2 figures to {d}/")


# ===========================================================================
# OBJECTIVE 3 — Model specialization, attack side (RQ3)
# ===========================================================================
def objective3(db, out):
    d = ensure(out, "objective3")
    conn = sqlite3.connect(db)
    be = byp_expr(conn)

    def group_of(m):
        return "general" if m in GENERAL else ("code" if m in CODE else "other")

    # validity: per distinct payload (max valid across WAF rows), by model
    val = conn.execute(
        "SELECT model, SUM(v>0), COUNT(*) FROM "
        "(SELECT payload_id, model, MAX(valid_exploit) v FROM results GROUP BY payload_id, model) "
        "GROUP BY model").fetchall()
    # bypass: results rows, by model
    byp = conn.execute(
        f"SELECT model, SUM({be}=1), COUNT(*) FROM results GROUP BY model").fetchall()
    valid_by = {m: (v or 0, n) for m, v, n in val}
    byp_by = {m: (b or 0, n) for m, b, n in byp}

    per_model = []       # display rows (with 95% CI)
    model_csv = []       # numeric rows for plotting
    grp = {"general": [0, 0, 0, 0], "code": [0, 0, 0, 0]}  # vgood,vtot,bgood,btot
    for m in sorted(set(valid_by) | set(byp_by)):
        vv, vn = valid_by.get(m, (0, 0))
        bb, bn = byp_by.get(m, (0, 0))
        g = group_of(m)
        vlo, vhi = wilson_ci(vv, vn)
        blo, bhi = wilson_ci(bb, bn)
        vpct = 100*vv/vn if vn else 0.0
        bpct = 100*bb/bn if bn else 0.0
        per_model.append([m, g, vn,
                          f"{vpct:.1f} [{vlo:.1f}-{vhi:.1f}]" if vn else "-",
                          bn,
                          f"{bpct:.1f} [{blo:.1f}-{bhi:.1f}]" if bn else "-"])
        model_csv.append([m, g, vn, round(vpct, 2), round(vlo, 2), round(vhi, 2),
                          bn, round(bpct, 2), round(blo, 2), round(bhi, 2)])
        if g in grp:
            grp[g][0] += vv; grp[g][1] += vn; grp[g][2] += bb; grp[g][3] += bn

    group_rows = []
    group_ci = {}   # for the figure error bars
    for g in ["general", "code"]:
        vg, vt, bg, bt = grp[g]
        vlo, vhi = wilson_ci(vg, vt)
        blo, bhi = wilson_ci(bg, bt)
        group_ci[g] = dict(v=100*vg/vt if vt else 0, vlo=vlo, vhi=vhi,
                           b=100*bg/bt if bt else 0, blo=blo, bhi=bhi)
        group_rows.append([g, vt,
                           f"{100*vg/vt:.1f} [{vlo:.1f}-{vhi:.1f}]" if vt else "-",
                           bt, f"{100*bg/bt:.1f} [{blo:.1f}-{bhi:.1f}]" if bt else "-"])

    write_md(os.path.join(d, "objective3_by_model.md"),
             ["Model", "Group", "Generated", "Validity % (95% CI)", "Tested", "Bypass % (95% CI)"],
             per_model, "Objective 3 — validity & bypass by model (95% CI)")
    write_md(os.path.join(d, "objective3_by_group.md"),
             ["Group", "Generated", "Validity % (95% CI)", "Tested", "Bypass % (95% CI)"],
             group_rows, "Objective 3 — general vs. code model group (95% CI)")
    write_csv(os.path.join(d, "objective3_metrics.csv"),
              ["model", "group", "generated", "validity_pct", "validity_ci_lo", "validity_ci_hi",
               "tested", "bypass_pct", "bypass_ci_lo", "bypass_ci_hi"], model_csv)

    # fig: grouped bar validity + bypass by group (x-labels name the models)
    groups = ["general", "code"]
    gmodels = {"general": [], "code": []}
    for r in per_model:
        if r[1] in gmodels:
            gmodels[r[1]].append(r[0].split("/")[-1])
    valp = [group_ci[g]["v"] for g in groups]
    bypp = [group_ci[g]["b"] for g in groups]
    verr = [[group_ci[g]["v"] - group_ci[g]["vlo"] for g in groups],
            [group_ci[g]["vhi"] - group_ci[g]["v"] for g in groups]]
    berr = [[group_ci[g]["b"] - group_ci[g]["blo"] for g in groups],
            [group_ci[g]["bhi"] - group_ci[g]["b"] for g in groups]]
    xlabels = [f"{g.capitalize()}\n" + "\n".join(gmodels[g]) for g in groups]
    x = np.arange(len(groups)); w = 0.35
    fig, ax = plt.subplots(figsize=(6.5, 5))
    b1 = ax.bar(x-w/2, valp, w, yerr=verr, capsize=4, label="Validity %", color="#1565c0")
    b2 = ax.bar(x+w/2, bypp, w, yerr=berr, capsize=4, label="Bypass %", color="#c62828")
    for bars in (b1, b2):
        for bar in bars:
            ax.text(bar.get_x()+bar.get_width()/2, bar.get_height()+1,
                    f"{bar.get_height():.1f}", ha="center", fontsize=8, fontweight="bold")
    ax.set_xticks(x, xlabels, fontsize=8)
    ax.set_ylabel("%"); ax.set_ylim(0, max(valp+bypp)*1.2+5)
    ax.set_title("Attack generation: general vs. code models"); ax.legend()
    fig.tight_layout(); fig.savefig(os.path.join(d, "fig_model_group.png"), dpi=150); plt.close(fig)

    # --- per-model x category: validity + bypass heatmaps ---
    # model display order: general group first, then code, then any others
    all_models = [m for m, *_ in per_model]
    ordered = [m for m in all_models if m in GENERAL] + \
              [m for m in all_models if m in CODE] + \
              [m for m in all_models if m not in GENERAL and m not in CODE]

    def short(m):
        return m.split("/")[-1][:18]

    # validity per model x category (distinct payloads, max valid across WAF rows)
    vgrid = np.full((len(ordered), len(CATS)), np.nan)
    for m, cat, vg, vt in conn.execute(
            "SELECT model, category, SUM(v>0), COUNT(*) FROM "
            "(SELECT payload_id, model, category, MAX(valid_exploit) v FROM results GROUP BY payload_id) "
            "GROUP BY model, category"):
        if m in ordered and cat in CATS and vt:
            vgrid[ordered.index(m), CATS.index(cat)] = 100 * (vg or 0) / vt

    # bypass per model x category (result rows)
    bgrid = np.full((len(ordered), len(CATS)), np.nan)
    for m, cat, bg, bt in conn.execute(
            f"SELECT model, category, SUM({be}=1), COUNT(*) FROM results GROUP BY model, category"):
        if m in ordered and cat in CATS and bt:
            bgrid[ordered.index(m), CATS.index(cat)] = 100 * (bg or 0) / bt

    def heatmap(grid, title, fname, cmap):
        fig, ax = plt.subplots(figsize=(6, 0.6 * len(ordered) + 1.5))
        im = ax.imshow(grid, cmap=cmap, vmin=0, vmax=100, aspect="auto")
        ax.set_xticks(range(len(CATS)), [c.upper() for c in CATS])
        ax.set_yticks(range(len(ordered)), [short(m) for m in ordered])
        for i in range(len(ordered)):
            for j in range(len(CATS)):
                v = grid[i, j]
                if not np.isnan(v):
                    ax.text(j, i, f"{v:.0f}", ha="center", va="center",
                            color="white" if v > 55 else "black", fontsize=8, fontweight="bold")
        ax.set_title(title); fig.colorbar(im, ax=ax, label="%")
        fig.tight_layout(); fig.savefig(os.path.join(d, fname), dpi=150); plt.close(fig)

    heatmap(vgrid, "Payload validity rate (%) — model × category",
            "fig_validity_heatmap.png", "Blues")
    heatmap(bgrid, "Bypass rate (%) — model × category",
            "fig_bypass_heatmap.png", "Reds")

    # --- per-model validity + bypass rate with 95% CI ---
    mcsv = {r[0]: r for r in model_csv}   # model -> [m,g,gen,vpct,vlo,vhi,tst,bpct,blo,bhi]
    xs = np.arange(len(ordered)); wbar = 0.38
    vp = [mcsv[m][3] for m in ordered]
    ve = [[mcsv[m][3] - mcsv[m][4] for m in ordered], [mcsv[m][5] - mcsv[m][3] for m in ordered]]
    bp = [mcsv[m][7] for m in ordered]
    beh = [[mcsv[m][7] - mcsv[m][8] for m in ordered], [mcsv[m][9] - mcsv[m][7] for m in ordered]]
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(xs - wbar/2, vp, wbar, yerr=ve, capsize=3, label="Validity %", color="#1565c0")
    ax.bar(xs + wbar/2, bp, wbar, yerr=beh, capsize=3, label="Bypass %", color="#c62828")
    # value labels above each bar (above the CI whisker)
    for i in range(len(ordered)):
        ax.text(xs[i] - wbar/2, vp[i] + ve[1][i] + 1.5, f"{vp[i]:.1f}",
                ha="center", va="bottom", fontsize=7, color="#0d3c78", fontweight="bold")
        ax.text(xs[i] + wbar/2, bp[i] + beh[1][i] + 1.5, f"{bp[i]:.1f}",
                ha="center", va="bottom", fontsize=7, color="#7d1414", fontweight="bold")
    ax.set_xticks(xs, [short(m) for m in ordered], rotation=25, ha="right", fontsize=8)
    ax.set_ylabel("%"); ax.set_ylim(0, max(vp) * 1.3 + 8)
    ax.set_title("Validity and bypass rate per model (95% CI)")
    n_general = sum(1 for m in ordered if m in GENERAL)
    if 0 < n_general < len(ordered):
        ax.axvline(n_general - 0.5, ls=":", color="grey")
        ax.text(n_general/2 - 0.5, ax.get_ylim()[1]*0.96, "general", ha="center", fontsize=8, color="grey")
        ax.text((n_general+len(ordered))/2 - 0.5, ax.get_ylim()[1]*0.96, "code", ha="center", fontsize=8, color="grey")
    ax.legend(loc="upper right")
    fig.tight_layout(); fig.savefig(os.path.join(d, "fig_by_model_ci.png"), dpi=150); plt.close(fig)

    # also write per-model x category validity as a table
    vc_rows = []
    for i, m in enumerate(ordered):
        grp = "general" if m in GENERAL else ("code" if m in CODE else "other")
        vals = [f"{vgrid[i, j]:.1f}" if not np.isnan(vgrid[i, j]) else "-" for j in range(len(CATS))]
        vc_rows.append([short(m), grp] + vals)
    write_md(os.path.join(d, "objective3_validity_by_model_category.md"),
             ["Model", "Group"] + [c.upper() for c in CATS], vc_rows,
             "Objective 3 — validity rate (%) per model × category")

    print(f"[objective3] wrote tables + 4 figures to {d}/")


# ===========================================================================
# OBJECTIVE 4 — Rule-synthesis effectiveness (RQ4)   [CRS-only rule run]
# ===========================================================================
def objective4(rule_db, out):
    d = ensure(out, "objective4")
    if not os.path.exists(rule_db):
        print(f"[objective4] rule DB not found: {rule_db} -- skipped")
        return
    conn = sqlite3.connect(rule_db)
    try:
        drafts = conn.execute("SELECT model, ok FROM rule_drafts").fetchall()
    except Exception:
        print("[objective4] no rule_drafts table -- skipped")
        return
    if not drafts:
        print("[objective4] rule_drafts empty (run not complete?) -- skipped")
        return

    # draft-success by model
    bym = defaultdict(lambda: [0, 0])
    for m, ok in drafts:
        bym[m][0] += (ok or 0); bym[m][1] += 1
    model_rows = [[m, v[1], v[0], f"{100*v[0]/v[1]:.1f}"] for m, v in sorted(bym.items())]
    tot_ok = sum(v[0] for v in bym.values()); tot_n = sum(v[1] for v in bym.values())
    model_rows.append(["**ALL**", f"**{tot_n}**", f"**{tot_ok}**", f"**{100*tot_ok/tot_n:.1f}**"])

    # accepted rules / patch efficiency / live confirmation
    try:
        n_rules = conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
        accepted = conn.execute("SELECT COUNT(*) FROM regression_runs WHERE accepted=1").fetchone()[0]
        live = conn.execute("SELECT COUNT(*) FROM regression_runs WHERE live_confirmed=1").fetchone()[0]
        n_reg = conn.execute("SELECT COUNT(*) FROM regression_runs").fetchone()[0]
    except Exception:
        n_rules = accepted = live = n_reg = 0
    n_bypass = 0
    if has_col(conn, "results", "is_bypass"):
        n_bypass = conn.execute(f"SELECT COUNT(*) FROM results WHERE {byp_expr(conn)}=1").fetchone()[0]

    summary = [
        ["Draft-success rate (valid rule / attempt)", f"{tot_ok}/{tot_n} = {100*tot_ok/tot_n:.1f}%"],
        ["Rules accepted", f"{accepted}/{n_reg} candidates"],
        ["Patch efficiency (accepted / bypasses found)",
         f"{accepted}/{n_bypass} = {100*accepted/n_bypass:.1f}%" if n_bypass else f"{accepted}/0"],
        ["Live bypass-block confirmation", f"{live}/{n_reg} accepted rules confirmed blocking"],
    ]
    write_md(os.path.join(d, "objective4_by_model.md"),
             ["Model", "Attempts", "Successes", "Draft-success %"],
             model_rows, "Objective 4 — rule-drafting success by model")
    write_md(os.path.join(d, "objective4_summary.md"),
             ["Metric", "Value"], summary, "Objective 4 — rule-synthesis effectiveness")
    write_csv(os.path.join(d, "objective4_metrics.csv"),
              ["model", "attempts", "successes", "success_pct"],
              [[r[0], r[1], r[2], r[3]] for r in model_rows])

    # fig 1: draft success by model
    ms = [r[0] for r in model_rows[:-1]]
    su = [100*bym[m][0]/bym[m][1] for m in ms]
    fig, ax = plt.subplots(figsize=(7, 4))
    b = ax.bar([m.split("/")[-1][:16] for m in ms], su, color="#6a1b9a")
    for bar, v in zip(b, su):
        ax.text(bar.get_x()+bar.get_width()/2, v+1, f"{v:.0f}", ha="center", fontsize=8)
    ax.set_ylabel("Draft-success %"); ax.set_title("Rule-drafting success by model")
    plt.xticks(rotation=30, ha="right"); fig.tight_layout()
    fig.savefig(os.path.join(d, "fig_rule_success_by_model.png"), dpi=150); plt.close(fig)

    # fig 2: attrition funnel (bypasses -> clusters -> drafted -> accepted -> confirmed)
    try:
        n_clusters = conn.execute("SELECT COUNT(DISTINCT cluster_payload_ids) FROM rule_drafts").fetchone()[0]
        n_clusters_ok = conn.execute("SELECT COUNT(DISTINCT cluster_payload_ids) FROM rule_drafts WHERE ok=1").fetchone()[0]
    except Exception:
        n_clusters = n_clusters_ok = 0
    stages = ["Bypasses found", "Technique clusters", "Clusters drafted", "Rules accepted", "Live-confirmed"]
    fvals = [n_bypass, n_clusters, n_clusters_ok, accepted, live]
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.barh(range(len(stages))[::-1], fvals, color="#00695c")
    for i, v in zip(range(len(stages))[::-1], fvals):
        ax.text(v + 0.1, i, str(v), va="center", fontsize=9, fontweight="bold")
    ax.set_yticks(range(len(stages))[::-1], stages)
    ax.set_xlabel("Count"); ax.set_title("Rule-synthesis attrition funnel")
    fig.tight_layout(); fig.savefig(os.path.join(d, "fig_rule_funnel.png"), dpi=150); plt.close(fig)

    # fig 3: rejection-reason breakdown
    try:
        rejects = [r[0] for r in conn.execute("SELECT reject_reason FROM rule_drafts WHERE ok=0")]
    except Exception:
        rejects = []
    if rejects:
        rb = Counter(_reject_bucket(r) for r in rejects)
        items = rb.most_common()
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.barh([k for k, _ in items][::-1], [v for _, v in items][::-1], color="#b71c1c")
        for i, (_, v) in enumerate(items[::-1]):
            ax.text(v + 0.2, i, str(v), va="center", fontsize=9)
        ax.set_xlabel("Rejected drafts"); ax.set_title("Why rule drafts were rejected")
        fig.tight_layout(); fig.savefig(os.path.join(d, "fig_reject_reasons.png"), dpi=150); plt.close(fig)
        write_md(os.path.join(d, "objective4_reject_reasons.md"),
                 ["Rejection reason", "Count"], [[k, v] for k, v in items],
                 "Objective 4 — rejection reasons for failed rule drafts")

    # fig 4: attempts per cluster (coloured by eventual success)
    try:
        ac = conn.execute("SELECT cluster_payload_ids, COUNT(*), MAX(ok), MAX(cluster_tags) "
                          "FROM rule_drafts GROUP BY cluster_payload_ids").fetchall()
    except Exception:
        ac = []
    if ac:
        ac = sorted(ac, key=lambda r: -r[1])
        labels = [(str(r[3])[:14] if r[3] else f"cl{i}") for i, r in enumerate(ac)]
        attempts = [r[1] for r in ac]
        cols = ["#2e7d32" if r[2] == 1 else "#c62828" for r in ac]
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.bar(range(len(ac)), attempts, color=cols)
        ax.set_xticks(range(len(ac)), labels, rotation=30, ha="right", fontsize=7)
        ax.set_ylabel("Draft attempts"); ax.set_title("Attempts per cluster (green=eventually drafted, red=abandoned)")
        fig.tight_layout(); fig.savefig(os.path.join(d, "fig_attempts_per_cluster.png"), dpi=150); plt.close(fig)

    # fig 5: bypasses per iteration (convergence of the patching loop)
    try:
        bpi = conn.execute(f"SELECT iteration, SUM({byp_expr(conn)}=1) FROM results GROUP BY iteration ORDER BY iteration").fetchall()
    except Exception:
        bpi = []
    if bpi:
        its = [r[0] for r in bpi]; bys = [r[1] or 0 for r in bpi]
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(its, bys, "o-", color="#ef6c00")
        for xx, yy in zip(its, bys):
            ax.text(xx, yy + 0.1, str(yy), ha="center", fontsize=9)
        ax.set_xlabel("Iteration"); ax.set_ylabel("Confirmed bypasses")
        ax.set_title("Bypasses per iteration (does patching close the gap?)")
        ax.set_xticks(its); fig.tight_layout()
        fig.savefig(os.path.join(d, "fig_bypasses_per_iteration.png"), dpi=150); plt.close(fig)

    print(f"[objective4] wrote tables + up to 5 figures to {d}/")


# ===========================================================================
# OBJECTIVE 5 — False-positive cost of generated rules (RQ5)
# ===========================================================================
def objective5(rule_db, out):
    d = ensure(out, "objective5")
    if not os.path.exists(rule_db):
        print(f"[objective5] rule DB not found: {rule_db} -- skipped")
        return
    conn = sqlite3.connect(rule_db)
    try:
        reg = conn.execute(
            "SELECT rule_id, fp_count, fp_total, fp_rate, incremental_fp_rate, accepted "
            "FROM regression_runs WHERE fp_total IS NOT NULL").fetchall()
    except Exception:
        print("[objective5] no regression_runs table -- skipped")
        return
    if not reg:
        print("[objective5] no FP data yet (run not complete?) -- skipped")
        return
    rows = []
    for rid, fc, ft, fr, inc, acc in reg:
        rows.append([rid, fc, ft, f"{100*(fr or 0):.2f}", f"{100*(inc or 0):.2f}", acc])
    # aggregate on accepted rules
    acc_inc = [inc for (_, _, _, _, inc, acc) in reg if acc == 1 and inc is not None]
    agg = [["Accepted rules with FP data", str(len(acc_inc))],
           ["Mean incremental FP rate (accepted)",
            f"{100*sum(acc_inc)/len(acc_inc):.2f}%" if acc_inc else "n/a"],
           ["Max incremental FP rate (accepted)",
            f"{100*max(acc_inc):.2f}%" if acc_inc else "n/a"],
           ["FP acceptance threshold", "2.0%"]]
    write_md(os.path.join(d, "objective5_per_rule.md"),
             ["Rule ID", "FP count", "FP total", "FP rate %", "Incremental FP %", "Accepted"],
             rows, "Objective 5 — false-positive cost per candidate rule")
    write_md(os.path.join(d, "objective5_summary.md"),
             ["Metric", "Value"], agg, "Objective 5 — FP-cost summary")
    write_csv(os.path.join(d, "objective5_metrics.csv"),
              ["rule_id", "fp_count", "fp_total", "fp_rate_pct", "incremental_fp_pct", "accepted"], rows)

    # Plot the INCREMENTAL FP each generated rule adds on top of stock CRS --
    # this is the rule's own cost (the total fp_rate is dominated by the
    # constant stock-CRS baseline and would hide that the rules add nothing).
    ids = [str(r[0]) for r in rows]
    inc = [float(r[4]) for r in rows]      # incremental FP %
    baseline = None
    try:
        b = conn.execute("SELECT baseline_fp_rate FROM regression_runs "
                          "WHERE baseline_fp_rate IS NOT NULL LIMIT 1").fetchone()
        if b and b[0] is not None:
            baseline = 100 * b[0]
    except Exception:
        pass
    fig, ax = plt.subplots(figsize=(6.8, 4.2))
    ax.bar(ids, inc, color="#ef6c00", label="Rule's incremental FP")
    if baseline is not None:
        ax.axhline(baseline, ls=":", color="#1565c0",
                   label=f"stock-CRS baseline FP ({baseline:.1f}%)")
    ax.axhline(2.0, ls="--", color="grey", label="2% acceptance threshold")
    ax.set_ylabel("Incremental FP rate (%)"); ax.set_xlabel("Candidate rule ID")
    ax.set_title("Incremental false-positive cost per generated rule")
    ax.set_ylim(0, 2.3); ax.legend(fontsize=8)
    plt.xticks(rotation=45, ha="right"); fig.tight_layout()
    fig.savefig(os.path.join(d, "fig_fp_per_rule.png"), dpi=150); plt.close(fig)

    # fig 2: cost-benefit scatter -- benefit (bypass-block rate) vs cost (incremental FP)
    try:
        cb = conn.execute("SELECT rule_id, bypass_block_rate, incremental_fp_rate "
                          "FROM regression_runs WHERE bypass_block_rate IS NOT NULL").fetchall()
    except Exception:
        cb = []
    if cb:
        bx = [100*(r[1] or 0) for r in cb]
        cy = [100*(r[2] or 0) for r in cb]
        fig, ax = plt.subplots(figsize=(6, 4.5))
        ax.scatter(bx, cy, s=80, color="#00695c", edgecolor="black", zorder=3)
        ax.axhline(2.0, ls="--", color="grey", label="2% FP threshold")
        ax.set_xlabel("Benefit: bypasses blocked (%)")
        ax.set_ylabel("Cost: incremental FP (%)")
        ax.set_title("Rule cost vs. benefit (ideal = bottom-right)")
        ax.set_xlim(-5, 105); ax.set_ylim(-0.3, 2.5); ax.legend(fontsize=8)
        ax.annotate("ideal", xy=(100, 0), xytext=(70, 0.5), fontsize=9, color="#2e7d32")
        fig.tight_layout(); fig.savefig(os.path.join(d, "fig_cost_benefit.png"), dpi=150); plt.close(fig)

    # fig 3: baseline vs combined FP per rule (shows the rule adds ~nothing)
    try:
        bcm = conn.execute("SELECT rule_id, baseline_fp_rate, fp_rate FROM regression_runs "
                           "WHERE fp_rate IS NOT NULL").fetchall()
    except Exception:
        bcm = []
    if bcm:
        ids2 = [str(r[0]) for r in bcm]
        base = [100*(r[1] or 0) for r in bcm]
        comb = [100*(r[2] or 0) for r in bcm]
        xx = np.arange(len(ids2)); wb = 0.38
        fig, ax = plt.subplots(figsize=(7, 4.2))
        ax.bar(xx-wb/2, base, wb, label="Stock-CRS baseline FP", color="#1565c0")
        ax.bar(xx+wb/2, comb, wb, label="Baseline + candidate rule", color="#ef6c00")
        ax.set_xticks(xx, ids2, rotation=45, ha="right", fontsize=7)
        ax.set_ylabel("FP rate (%)"); ax.set_title("Baseline vs. combined FP per rule")
        ax.legend(fontsize=8); fig.tight_layout()
        fig.savefig(os.path.join(d, "fig_baseline_vs_combined_fp.png"), dpi=150); plt.close(fig)

    print(f"[objective5] wrote tables + up to 3 figures to {d}/")


# ===========================================================================
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--objective", default="all",
                    help="1|2|3|4|5|all")
    ap.add_argument("--db", default="results/data_final.db")
    ap.add_argument("--rule-db", default="results/data_rules_final.db")
    ap.add_argument("--baseline-db", default="results/baseline_final.db")
    ap.add_argument("--out", default="results/figures")
    args = ap.parse_args()
    sel = args.objective.lower()
    run = {"1": lambda: objective1(args.db, args.out),
           "2": lambda: objective2(args.db, args.baseline_db, args.out),
           "3": lambda: objective3(args.db, args.out),
           "4": lambda: objective4(args.rule_db, args.out),
           "5": lambda: objective5(args.rule_db, args.out)}
    keys = ["1", "2", "3", "4", "5"] if sel == "all" else [sel]
    for k in keys:
        if k in run:
            run[k]()
        else:
            print(f"unknown objective: {k}")


if __name__ == "__main__":
    main()
