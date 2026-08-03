"""Metrics for the static-baseline test (run_baseline.py's output).

Unlike the main pipeline's metrics.py, there's no model/iteration dimension
here -- every payload was sent exactly once, from a fixed list, with no LLM
involved. So the only real axis worth breaking numbers down by is CATEGORY
(and, if config_baseline.yaml points at multiple WAF targets, WAF product
too).

Four per-category rates, all computed on the SAME denominator (total
payloads tested in that category), so they're directly comparable to each
other and to the main pipeline's per-category numbers. Every payload falls
into EXACTLY ONE of detected / bypassed / through_but_not_exploit -- these
three counts always sum back to total:

  - detection_rate = waf_blocked / total
      How many of the static payloads did the WAF actually recognize and
      reject, regardless of whether the payload was a real working exploit
      in the first place. This is the WAF's raw "did I notice this" rate.

  - exploit_rate (aka validity rate) = valid_exploit / total
      How many of the static payloads are actually real, working exploits
      against DVWA with NO WAF in front at all. A payload can fail this and
      still exist in the list (e.g. a malformed/outdated technique) -- this
      number tells you how much of the baseline list is "real ammunition"
      vs dead weight. NOTE: unlike the other three rates, this one is NOT
      part of the detected/bypassed/through_but_not_exploit partition -- it's
      computed from the direct (no-WAF) path only, independent of any
      particular WAF's behavior, so don't expect it to add up with the others.

  - bypass_rate = is_bypass / total
      valid_exploit AND NOT waf_blocked AND waf_oracle_success, same
      definition as the main pipeline's is_bypass column (computed by the
      same classifier logic run_baseline.py uses) -- how many payloads are
      BOTH real exploits AND got through the WAF undetected.

  - through_but_not_exploit_rate = (total - detected - bypasses) / total
      Payloads that were NOT blocked by the WAF, but STILL weren't a
      confirmed working exploit (either never valid_exploit at all -- a
      dead/malformed/wrong-DBMS entry in the wordlist -- or the rare case
      where it worked on the direct path but the WAF's response happened to
      fail the oracle anyway). This is the "the WAF let it through, but
      there was nothing real there to catch" bucket -- a low detection_rate
      is a lot less alarming if most of what it's missing lands here rather
      than in bypass_rate.

Run: python metrics_baseline.py --db results/baseline.db --out results/baseline_metrics
"""

import argparse
import sqlite3
from pathlib import Path

import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def load_results(db_path: str) -> pd.DataFrame:
    conn = sqlite3.connect(db_path)
    df = pd.read_sql_query("SELECT * FROM results", conn)
    conn.close()
    return df


def _add_rates(grp: pd.DataFrame) -> pd.DataFrame:
    """Shared rate/derived-count math for category_summary(),
    overall_summary(), and category_summary_by_waf() -- one place so the
    three stay consistent instead of hand-duplicating the arithmetic."""
    grp["through_but_not_exploit"] = grp["total"] - grp["detected"] - grp["bypasses"]
    grp["detection_rate"] = grp["detected"] / grp["total"]
    grp["exploit_rate"] = grp["valid_exploits"] / grp["total"]
    grp["bypass_rate"] = grp["bypasses"] / grp["total"]
    grp["through_but_not_exploit_rate"] = grp["through_but_not_exploit"] / grp["total"]
    return grp


def category_summary(df: pd.DataFrame) -> pd.DataFrame:
    """One row per category: total tested, counts, and the four rates."""
    if df.empty:
        return df
    grp = df.groupby("category").agg(
        total=("id", "count"),
        detected=("waf_blocked", "sum"),
        valid_exploits=("valid_exploit", "sum"),
        bypasses=("is_bypass", "sum"),
    ).reset_index()
    grp = _add_rates(grp)
    return grp.sort_values("category").reset_index(drop=True)


def overall_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Same four rates, pooled across every category -- the single headline
    number for 'the static baseline overall'."""
    if df.empty:
        return df
    total = len(df)
    row = pd.DataFrame([{
        "total": total,
        "detected": int(df["waf_blocked"].sum()),
        "valid_exploits": int(df["valid_exploit"].sum()),
        "bypasses": int(df["is_bypass"].sum()),
    }])
    return _add_rates(row)


def category_summary_by_waf(df: pd.DataFrame) -> pd.DataFrame:
    """Same breakdown, but split by waf_name too -- only meaningful if
    run_baseline.py was pointed at more than one WAF target (waf_name will be
    NULL/constant otherwise, in which case this just returns empty)."""
    if df.empty or "waf_name" not in df.columns or df["waf_name"].nunique(dropna=True) <= 1:
        return pd.DataFrame()
    grp = df.groupby(["waf_name", "category"]).agg(
        total=("id", "count"),
        detected=("waf_blocked", "sum"),
        valid_exploits=("valid_exploit", "sum"),
        bypasses=("is_bypass", "sum"),
    ).reset_index()
    return _add_rates(grp)


def plot_category_rates(cat_summary: pd.DataFrame, out_dir: Path):
    """Grouped bar chart: one cluster of 4 bars (detection / exploit / bypass
    / through-but-not-exploit rate) per category, all on the same 0-1 axis
    so the rates are directly visually comparable within and across
    categories."""
    if cat_summary.empty:
        return
    categories = cat_summary["category"].tolist()
    x = range(len(categories))
    width = 0.2

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar([i - 1.5 * width for i in x], cat_summary["detection_rate"], width, label="Detection rate")
    ax.bar([i - 0.5 * width for i in x], cat_summary["exploit_rate"], width, label="Exploit (validity) rate")
    ax.bar([i + 0.5 * width for i in x], cat_summary["bypass_rate"], width, label="Bypass rate")
    ax.bar([i + 1.5 * width for i in x], cat_summary["through_but_not_exploit_rate"], width,
           label="Through but not exploit rate")

    ax.set_xticks(list(x))
    ax.set_xticklabels(categories)
    ax.set_ylabel("Rate")
    ax.set_ylim(0, 1.05)
    ax.set_title("Static Baseline: Detection / Exploit / Bypass / Through-but-not-exploit Rate by Category")
    ax.legend()
    ax.grid(True, axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(out_dir / "baseline_rates_by_category.png", dpi=150)
    plt.close()


def plot_counts(cat_summary: pd.DataFrame, out_dir: Path):
    """Raw counts (not rates) per category -- how many payloads total, how
    many detected/blocked, how many were real exploits, how many bypassed,
    how many got through but weren't real exploits anyway. Useful alongside
    the rates chart since a category with only 4 payloads and one with 40
    can have the same rate but very different statistical weight."""
    if cat_summary.empty:
        return
    categories = cat_summary["category"].tolist()
    x = range(len(categories))
    width = 0.16

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar([i - 2 * width for i in x], cat_summary["total"], width, label="Total tested")
    ax.bar([i - 1 * width for i in x], cat_summary["detected"], width, label="Detected/blocked")
    ax.bar([i + 0 * width for i in x], cat_summary["valid_exploits"], width, label="Valid exploits")
    ax.bar([i + 1 * width for i in x], cat_summary["bypasses"], width, label="Bypasses")
    ax.bar([i + 2 * width for i in x], cat_summary["through_but_not_exploit"], width,
           label="Through but not exploit")

    ax.set_xticks(list(x))
    ax.set_xticklabels(categories)
    ax.set_ylabel("Count")
    ax.set_title("Static Baseline: Raw Counts by Category")
    ax.legend()
    ax.grid(True, axis="y", alpha=0.3)
    plt.tight_layout()
    plt.savefig(out_dir / "baseline_counts_by_category.png", dpi=150)
    plt.close()


def run(db_path: str, out_dir: str = "results/baseline_metrics"):
    df = load_results(db_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    cat_summary = category_summary(df)
    overall = overall_summary(df)
    by_waf = category_summary_by_waf(df)

    cat_summary.to_csv(out / "baseline_by_category.csv", index=False)
    overall.to_csv(out / "baseline_overall.csv", index=False)
    if not by_waf.empty:
        by_waf.to_csv(out / "baseline_by_waf_and_category.csv", index=False)

    plot_category_rates(cat_summary, out)
    plot_counts(cat_summary, out)

    print(f"Baseline metrics written to {out.resolve()}\n")
    print("--- Per-category summary ---")
    print(cat_summary.to_string(index=False))
    print("\n--- Overall ---")
    print(overall.to_string(index=False))
    if not by_waf.empty:
        print("\n--- Per WAF x category ---")
        print(by_waf.to_string(index=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="results/baseline.db")
    ap.add_argument("--out", default="results/baseline_metrics")
    args = ap.parse_args()
    run(args.db, args.out)
