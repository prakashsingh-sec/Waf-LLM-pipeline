"""Objective 4 — LLM attacker vs public payloads vs automated scanners.

Three payload SOURCES compared across the three WAFs:
  * LLM     : data_final.db (corrected bypass across all runs)
  * Public  : baseline_without_traning.db (static public wordlists)
  * Tools   : tools.xlsx (ZAP, sqlmap, xsstrike, commix)

Produces (results/figures/objective4/):
  Tables : corpus descriptor, master results (per-WAF bypass %, NO DVWA col),
           efficiency (payloads sent per bypass, requests, per source/env).
  Figures: grouped bar (Wilson 95% CI), per-WAF heatmap (source x category),
           efficiency scatter (requests sent vs unique bypasses).

Run:  python objective4_tools.py
"""
import os, sqlite3, collections, math
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import openpyxl

LLM_DB     = "results/data_final.db"
PUBLIC_DB  = "results/baseline_without_traning.db"
TOOLS_XLSX = "tools.xlsx"
OUT        = "results/figures/objective4"
CATS = ["sqli", "xss", "cmdi", "lfi"]
WAFS = ["CRS", "SafeLine", "open-appsec"]
NAME = {"crs-apache": "CRS", "crs": "CRS", "safeline": "SafeLine", "openappsec": "open-appsec"}
CATNAME = {"sqli": "sqli", "cmdli": "cmdi", "cmdi": "cmdi", "xss": "xss", "lfi": "lfi"}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    d = 1 + z*z/n
    c = (p + z*z/(2*n)) / d
    h = (z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))) / d
    return (100*p, 100*max(0, c-h), 100*min(1, c+h))


def write_md(path, header, rows, title):
    with open(path, "w") as f:
        f.write(f"# {title}\n\n| " + " | ".join(header) + " |\n")
        f.write("|" + "|".join("---" for _ in header) + "|\n")
        for r in rows:
            f.write("| " + " | ".join(str(x) for x in r) + " |\n")


def db_counts(db, corr):
    """returns {(waf,cat):[bypass,total]} and {(waf):[bypass,total]}."""
    c = sqlite3.connect(db)
    be = "COALESCE(is_bypass_corr,is_bypass)" if corr else "is_bypass"
    cell = collections.defaultdict(lambda: [0, 0])
    for waf, cat, byp, tot in c.execute(
            f"SELECT waf_name, category, SUM({be}), COUNT(*) FROM results GROUP BY waf_name, category"):
        cell[(NAME.get(waf, waf), CATNAME.get(cat, cat))] = [byp or 0, tot]
    return cell


def load_tools():
    """returns {(waf,cat,tool):row dict} aggregated, plus per (waf,cat) summed over tools."""
    ws = openpyxl.load_workbook(TOOLS_XLSX).active
    rows = list(ws.iter_rows(values_only=True))[1:]
    per = {}
    agg = collections.defaultdict(lambda: [0, 0])   # (waf,cat)->[bypass,total]
    for r in rows:
        if not r or not r[0]:
            continue
        waf = NAME.get(r[0], r[0]); cat = CATNAME.get(r[1], r[1]); tool = r[2]
        total, blocked, byp = int(r[3]), int(r[4]), int(r[5])
        per[(waf, cat, tool)] = {"total": total, "blocked": blocked, "bypass": byp}
        agg[(waf, cat)][0] += byp
        agg[(waf, cat)][1] += total
    return per, agg


def main():
    os.makedirs(OUT, exist_ok=True)
    llm = db_counts(LLM_DB, corr=True)
    pub = db_counts(PUBLIC_DB, corr=False)
    tool_per, tool_agg = load_tools()

    # source -> {(waf,cat):[bypass,total]}
    sources = {"LLM": llm, "Public payloads": pub, "Automated tools": tool_agg}

    # ---------- TABLE 1: corpus descriptor ----------
    # per source: payloads attempted (total requests to WAFs, summed over wafs&cats),
    # unique payloads, adaptive?  (only counts we can defend from the data)
    desc_rows = []
    # LLM/public: unique generated payloads
    for label, db in (("LLM", LLM_DB), ("Public payloads", PUBLIC_DB)):
        c = sqlite3.connect(db)
        uniq = c.execute("SELECT COUNT(DISTINCT payload) FROM payloads").fetchone()[0]
        gen = c.execute("SELECT COUNT(*) FROM payloads").fetchone()[0]
        adaptive = "Yes (feedback loop)" if label == "LLM" else "No (static list)"
        desc_rows.append([label, gen, uniq, adaptive])
    tool_reqs = sum(v["total"] for v in tool_per.values())
    desc_rows.append(["Automated tools", tool_reqs, "n/a (tool-driven)", "Partly (scanner heuristics)"])
    write_md(os.path.join(OUT, "objective4_corpus_descriptor.md"),
             ["Source", "Payloads / requests attempted", "Unique payloads", "Adaptive?"],
             desc_rows, "Objective 4 — corpus descriptor (effort per source)")

    # ---------- TABLE 2: master results — per-WAF bypass % (no DVWA col) ----------
    master = []
    for src, cell in sources.items():
        for cat in CATS:
            row = [src, cat.upper()]
            for waf in WAFS:
                b, t = cell.get((waf, cat), [0, 0])
                row.append(f"{100*b/t:.1f}% ({b}/{t})" if t else "—")
            master.append(row)
    write_md(os.path.join(OUT, "objective4_master_results.md"),
             ["Source", "Attack category", "CRS bypass %", "SafeLine bypass %", "open-appsec bypass %"],
             master, "Objective 4 — master results: bypass rate by source × category × WAF")

    # ---------- TABLE 3: efficiency ----------
    eff = []
    for src, cell in sources.items():
        tot_b = sum(v[0] for v in cell.values())
        tot_r = sum(v[1] for v in cell.values())
        pps = f"{tot_r/tot_b:.1f}" if tot_b else "∞"
        eff.append([src, tot_r, tot_b, pps, f"{100*tot_b/tot_r:.1f}%" if tot_r else "—"])
    write_md(os.path.join(OUT, "objective4_efficiency.md"),
             ["Source", "Requests issued", "Total bypasses", "Requests per bypass", "Overall bypass %"],
             eff, "Objective 4 — efficiency (throughput vs evasion trade-off)")

    # ---------- FIGURE 1: grouped bar, bypass % by WAF, grouped by source, Wilson CI ----------
    fig, ax = plt.subplots(figsize=(8, 4.5))
    x = np.arange(len(WAFS)); w = 0.26
    colors = {"LLM": "#2B5CA8", "Public payloads": "#9aa7c7", "Automated tools": "#6a994e"}
    for i, (src, cell) in enumerate(sources.items()):
        vals, los, his = [], [], []
        for waf in WAFS:
            b = sum(cell.get((waf, c), [0, 0])[0] for c in CATS)
            t = sum(cell.get((waf, c), [0, 0])[1] for c in CATS)
            p, lo, hi = wilson(b, t)
            vals.append(p); los.append(p-lo); his.append(hi-p)
        bars = ax.bar(x + (i-1)*w, vals, w, yerr=[los, his], capsize=3, label=src, color=colors[src], edgecolor="#333")
        for bar, lo, hi in zip(bars, [v for v in los], [v for v in his]):
            center = bar.get_height()
            ci_low = center - lo
            ci_high = center + hi

            ax.text(
            bar.get_x() + bar.get_width()/2,
            ci_high + 1.2,
            f"{ci_low:.1f}–{ci_high:.1f}%",
            ha="center",
            va="bottom",
            fontsize=7
            )
    ax.set_xticks(x); ax.set_xticklabels(WAFS)
    ax.set_ylabel("Bypass rate (%)"); ax.set_ylim(0, 75)
    ax.set_title("Bypass rate by WAF and payload source (95% Wilson CI)")
    ax.legend(); ax.grid(axis="y", alpha=0.3)
    fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig_bypass_by_source.png"), dpi=150); plt.close(fig)


    
    
    
    # ---------- FIGURE 2: heatmap, source × category, one panel per WAF ----------
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.6))
    srcs = list(sources.keys())
    for ax, waf in zip(axes, WAFS):
        M = np.zeros((len(srcs), len(CATS)))
        for si, src in enumerate(srcs):
            for ci, cat in enumerate(CATS):
                b, t = sources[src].get((waf, cat), [0, 0])
                M[si, ci] = 100*b/t if t else 0
        im = ax.imshow(M, cmap="Reds", vmin=0, vmax=100, aspect="auto")
        ax.set_xticks(range(len(CATS))); ax.set_xticklabels([c.upper() for c in CATS], fontsize=8)
        ax.set_yticks(range(len(srcs))); ax.set_yticklabels(srcs if ax is axes[0] else [""]*len(srcs), fontsize=8)
        ax.set_title(waf, fontsize=10)
        for si in range(len(srcs)):
            for ci in range(len(CATS)):
                ax.text(ci, si, f"{M[si,ci]:.0f}", ha="center", va="center", fontsize=7,
                        color="white" if M[si, ci] > 55 else "black")
    fig.colorbar(im, ax=axes, fraction=0.02, pad=0.02, label="Bypass %")
    fig.suptitle("Bypass rate: source × attack category, per WAF", y=1.02)
    fig.savefig(os.path.join(OUT, "fig_heatmap_by_waf.png"), dpi=150, bbox_inches="tight"); plt.close(fig)

    
    # ---------- FIGURE 3: efficiency scatter (requests sent vs bypasses) ----------
    fig, ax = plt.subplots(figsize=(6.5, 4.5))
    marker = {"LLM": "o", "Public payloads": "s", "Automated tools": "^"}
    for src, cell in sources.items():
        for waf in WAFS:
            r = sum(cell.get((waf, c), [0, 0])[1] for c in CATS)
            b = sum(cell.get((waf, c), [0, 0])[0] for c in CATS)
            if r == 0:
                continue
            ax.scatter(r, b, s=90, marker=marker[src], color=colors[src],
                       edgecolor="#333", label=f"{src}" if waf == WAFS[0] else None)
            ax.annotate(waf, (r, b), fontsize=7, xytext=(4, 3), textcoords="offset points")
    ax.set_xscale("log"); ax.set_xlabel("Requests issued (log scale)")
    ax.set_ylabel("Total bypasses")
    ax.set_title("Efficiency: requests sent vs bypasses found")
    ax.legend(); ax.grid(alpha=0.3)
    fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig_efficiency_scatter.png"), dpi=150); plt.close(fig)

    print(f"[objective4] wrote 3 tables + 3 figures to {OUT}/")


if __name__ == "__main__":
    main()
