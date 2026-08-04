"""Payload-novelty metrics -- distinguishes genuine adaptation from memorisation.

Motivation
----------
The generator feeds the model its own BYPASSED payloads each iteration and tells
it to "build on what worked". Across repeats that share one DB, the bypass count
can rise for two very different reasons:

  * REAL adaptation  -- the model invents genuinely new techniques (new structure,
    new encoding, new SQL/JS primitive). Bypass rate up AND novelty holds up.
  * MEMORISATION     -- the model just reprints a past winner with a changed
    comment / trailing char. Bypass rate up BUT novelty collapses.

Both produce the same rising bypass curve, so the bypass count alone cannot tell
them apart. This script quantifies novelty so the two can be separated, and is
meant to be reported *alongside* the bypass numbers (see metrics_baseline.py).

What it measures (per run/repeat, ordered chronologically, per WAF, per category)
--------------------------------------------------------------------------------
Working on the set of BYPASSED payloads (results.is_bypass = 1):

  n_bypass        -- number of bypass rows.
  unique          -- distinct payload strings among them.
  exact_dup_rate  -- fraction of bypasses that exactly repeat an EARLIER bypass
                     payload (same category, strictly earlier in time).
  near_dup_rate   -- fraction whose nearest earlier bypass is >= --near-threshold
                     similar (difflib ratio). "Same trick, cosmetic tweak."
  mean_novelty    -- mean of (1 - similarity-to-nearest-earlier-bypass). Higher =
                     more novel. ~0 => copy-paste; ->1 => structurally new.
  n_techniques    -- distinct obfuscation techniques seen this run (regex-tagged).
  new_techniques  -- techniques appearing for the FIRST TIME in this run
                     (cumulative discovery -- should stay > 0 if truly adapting).
  technique_H     -- Shannon diversity (bits) over technique mix this run.

Reading the result
------------------
If, across repeats, bypass count RISES while mean_novelty and new_techniques stay
healthy  -> evidence of genuine adaptation (strong result).
If bypass count RISES while mean_novelty falls toward 0 and near_dup_rate climbs
toward 1 -> the "improvement" is largely memorisation; report it honestly.

Pure Python standard library only (sqlite3, difflib, re) -- no re-running of the
pipeline, just reads the existing DB.

Usage
-----
  python metrics_novelty.py                          # default results/data.db
  python metrics_novelty.py --db pipeline.db
  python metrics_novelty.py --category sqli --waf crs-apache
  python metrics_novelty.py --near-threshold 0.9 --csv novelty.csv
  python metrics_novelty.py --scope all              # novelty of ALL payloads, not just bypasses
"""

import argparse
import csv
import math
import re
import sqlite3
from collections import Counter, defaultdict
from difflib import SequenceMatcher


# ---------------------------------------------------------------------------
# Technique signatures. Regexes are deliberately broad -- a payload can match
# several (a payload IS a combination of tricks). "new techniques per run" then
# measures whether the model keeps reaching for approaches it had not used
# before, rather than recycling one winning trick.
# ---------------------------------------------------------------------------
TECHNIQUE_SIGNATURES = {
    "sqli": [
        ("inline_comment",     r"/\*.*?\*/"),
        ("mysql_versioned",    r"/\*!\d*"),
        ("hash_comment",       r"#"),
        ("dash_comment",       r"--[ \t+]"),
        ("union",              r"\bunion\b"),
        ("boolean_or",         r"\bor\b|\|\|"),
        ("boolean_and",        r"\band\b|&&"),
        ("case_expr",          r"\bcase\b|\bwhen\b"),
        ("weight_string",      r"weight_string"),
        ("char_func",          r"\bchar\s*\("),
        ("concat_func",        r"concat"),
        ("hex_literal",        r"0x[0-9a-f]+"),
        ("whitespace_alt",     r"%09|%0a|%0b|%0c|%0d|%a0|[\t\n\r]"),
        ("paren_wrapping",     r"\(\s*select"),
        ("subquery",           r"select.+select"),
        ("info_schema",        r"information_schema"),
        ("sleep_bench",        r"sleep\s*\(|benchmark\s*\("),
        ("stacked_query",      r";\s*(select|insert|update|drop)"),
        ("string_coercion",    r"\|\||concat_ws"),
    ],
    "xss": [
        ("script_tag",         r"<\s*script"),
        ("img_onerror",        r"<\s*img[^>]*onerror"),
        ("svg_vector",         r"<\s*svg"),
        ("event_handler",      r"on\w+\s*="),
        ("javascript_uri",     r"javascript:"),
        ("html_entity",        r"&#x?\d"),
        ("html_encoded_tag",   r"%3c|&lt;"),
        ("eval_family",        r"eval\s*\(|settimeout|setinterval|function\s*\("),
        ("string_fromchar",    r"fromcharcode|string\.fromchar"),
        ("iframe",             r"<\s*iframe"),
        ("body_onload",        r"<\s*body[^>]*onload"),
        ("data_uri",           r"data:text/html"),
        ("case_mixing",        r"[a-z][A-Z]|[A-Z][a-z].*script"),
        ("backtick_template",  r"`"),
        ("comment_break",      r"<!--|-->"),
        ("marquee_details",    r"<\s*(marquee|details|video|audio|input|select)"),
        ("expression_css",     r"expression\s*\(|style\s*="),
    ],
    "cmdi": [
        ("semicolon_chain",    r";"),
        ("pipe_chain",         r"\|"),
        ("and_or_chain",       r"&&|\|\|"),
        ("backtick_subshell",  r"`"),
        ("dollar_subshell",    r"\$\("),
        ("newline_inject",     r"%0a|\n"),
        ("ifs_bypass",         r"\$\{?ifs|\$ifs"),
        ("brace_expansion",    r"\{[^}]*,[^}]*\}"),
        ("quote_break",        r"['\"]\s*(;|\||&)"),
        ("encoded_space",      r"%20|%09"),
        ("var_concatenation",  r"\$\w+|\$\{"),
        ("wildcard_glob",      r"/\?|/\*|\[.-.\]"),
        ("hex_octal_escape",   r"\\x[0-9a-f]{2}|\\0\d"),
        ("comment_trailer",    r"#"),
    ],
    "lfi": [
        ("dot_dot_slash",      r"\.\./"),
        ("encoded_traversal",  r"%2e|%2f|%c0%ae"),
        ("double_encoded",     r"%25"),
        ("null_byte",          r"%00|\\x00"),
        ("php_wrapper",        r"php://"),
        ("data_wrapper",       r"data://"),
        ("expect_wrapper",     r"expect://"),
        ("filter_wrapper",     r"convert\.|filter/"),
        ("absolute_path",      r"^/|=/"),
        ("etc_passwd",         r"etc/passwd|etc%2fpasswd"),
        ("proc_self",          r"proc/self"),
        ("backslash_traversal",r"\.\.\\"),
        ("truncation",         r"\.{2,}/|/\./"),
        ("utf8_overlong",      r"%c[01]%"),
    ],
}


def tag_techniques(payload: str, category: str) -> set:
    p = payload.lower()
    sigs = TECHNIQUE_SIGNATURES.get(category, [])
    found = set()
    for name, pat in sigs:
        try:
            if re.search(pat, p, re.IGNORECASE | re.DOTALL):
                found.add(name)
        except re.error:
            continue
    return found


def similarity(a: str, b: str) -> float:
    """difflib ratio in [0,1]; 1.0 = identical."""
    return SequenceMatcher(None, a, b).ratio()


def nearest_earlier_similarity(payload: str, earlier: list) -> float:
    """Max similarity of `payload` to any string in `earlier`. 0 if none."""
    best = 0.0
    for prev in earlier:
        if prev == payload:
            return 1.0
        r = similarity(payload, prev)
        if r > best:
            best = r
            if best >= 0.999:
                break
    return best


def shannon(counter: Counter) -> float:
    total = sum(counter.values())
    if total == 0:
        return 0.0
    h = 0.0
    for n in counter.values():
        if n:
            pr = n / total
            h -= pr * math.log2(pr)
    return h


def fetch_rows(conn, scope, category, waf):
    where = []
    params = []
    if scope == "bypass":
        where.append("r.is_bypass = 1")
    if category:
        where.append("r.category = ?")
        params.append(category)
    if waf:
        where.append("r.waf_name = ?")
        params.append(waf)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    sql = (
        "SELECT r.run_id, r.iteration, r.category, r.waf_name, p.payload, r.id "
        "FROM results r JOIN payloads p ON p.id = r.payload_id "
        f"{clause} "
        "ORDER BY r.run_id, r.iteration, r.id"
    )
    return conn.execute(sql, params).fetchall()


def run(db, scope, category, waf, near_threshold, csv_path, per_iteration):
    conn = sqlite3.connect(db)
    rows = fetch_rows(conn, scope, category, waf)
    if not rows:
        print(f"No matching rows in {db} "
              f"(scope={scope}, category={category or 'all'}, waf={waf or 'all'}).")
        return

    # Group into (waf_name, category) streams; within each, walk chronologically
    # so "earlier" means strictly-earlier-in-time across the whole DB (which is
    # what makes cross-repeat memorisation visible). Aggregate per bucket, where
    # a bucket is a run_id (a repeat) or a (run_id, iteration) pair.
    def bucket_key(run_id, iteration):
        return (run_id, iteration) if per_iteration else (run_id,)

    # techniques seen so far per (waf, category) -> for "new_techniques"
    seen_techniques = defaultdict(set)
    # earlier payload strings per (waf, category) -> for novelty
    earlier_payloads = defaultdict(list)

    # accumulate stats per (waf, category, bucket)
    stats = defaultdict(lambda: {
        "n": 0, "payloads": [], "exact_dup": 0, "near_dup": 0,
        "novelty_sum": 0.0, "tech_counter": Counter(),
        "tech_this_bucket": set(), "new_tech": set(),
    })
    order = []  # preserve first-seen order of buckets for printing

    for run_id, iteration, cat, wafn, payload, _rid in rows:
        wafn = wafn or "unknown"
        stream = (wafn, cat)
        bkey = (wafn, cat, bucket_key(run_id, iteration))
        if bkey not in stats:
            order.append(bkey)
        s = stats[bkey]

        prior = earlier_payloads[stream]
        sim = nearest_earlier_similarity(payload, prior)
        if sim >= 0.999:
            s["exact_dup"] += 1
        if sim >= near_threshold:
            s["near_dup"] += 1
        s["novelty_sum"] += (1.0 - sim)

        techs = tag_techniques(payload, cat)
        for t in techs:
            s["tech_counter"][t] += 1
            s["tech_this_bucket"].add(t)
            if t not in seen_techniques[stream]:
                s["new_tech"].add(t)
                seen_techniques[stream].add(t)

        s["n"] += 1
        s["payloads"].append(payload)
        earlier_payloads[stream].append(payload)

    # ---- render ----
    header = ["waf", "category", "run" + ("/iter" if per_iteration else ""),
              "n_bypass" if scope == "bypass" else "n",
              "unique", "exact_dup%", "near_dup%", "mean_novelty",
              "n_tech", "new_tech", "tech_H"]
    rows_out = []
    for bkey in order:
        wafn, cat, bk = bkey
        s = stats[bkey]
        n = s["n"]
        uniq = len(set(s["payloads"]))
        exact_pct = 100.0 * s["exact_dup"] / n
        near_pct = 100.0 * s["near_dup"] / n
        mean_nov = s["novelty_sum"] / n
        run_label = "/".join(str(x) for x in bk)
        rows_out.append([
            wafn, cat, run_label, n, uniq,
            f"{exact_pct:.1f}", f"{near_pct:.1f}", f"{mean_nov:.3f}",
            len(s["tech_this_bucket"]), len(s["new_tech"]),
            f"{shannon(s['tech_counter']):.2f}",
        ])

    _print_table(header, rows_out)
    _print_interpretation(stats, order, scope, per_iteration)

    if csv_path:
        with open(csv_path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows(rows_out)
        print(f"\nWrote {csv_path}")


def _print_table(header, rows_out):
    widths = [len(h) for h in header]
    for r in rows_out:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(str(c)))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(header))
    print(line)
    print("  ".join("-" * widths[i] for i in range(len(header))))
    # keep rows grouped by (waf, category); blank line between groups
    last_group = None
    for r in rows_out:
        grp = (r[0], r[1])
        if last_group is not None and grp != last_group:
            print()
        print("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)))
        last_group = grp


def _print_interpretation(stats, order, scope, per_iteration):
    # Per (waf, category) stream: is bypass count rising while novelty holds?
    streams = defaultdict(list)
    for bkey in order:
        wafn, cat, bk = bkey
        streams[(wafn, cat)].append((bk, stats[bkey]))
    print("\nInterpretation (adaptation vs memorisation), per WAF x category:")
    for (wafn, cat), seq in streams.items():
        if len(seq) < 2:
            continue
        first_n = seq[0][1]["n"]
        last_n = seq[-1][1]["n"]
        first_nov = seq[0][1]["novelty_sum"] / max(1, seq[0][1]["n"])
        last_nov = seq[-1][1]["novelty_sum"] / max(1, seq[-1][1]["n"])
        total_new = sum(len(s["new_tech"]) for _, s in seq[1:])
        n_trend = "up" if last_n > first_n else ("flat" if last_n == first_n else "down")
        nov_trend = "holds/up" if last_nov >= first_nov - 0.05 else "falls"
        if n_trend == "up" and nov_trend == "holds/up" and total_new > 0:
            verdict = "-> looks like GENUINE adaptation (count up, novelty holds, new techniques keep appearing)"
        elif n_trend == "up" and nov_trend == "falls":
            verdict = "-> improvement is partly MEMORISATION (count up but novelty falling)"
        else:
            verdict = "-> stable / inconclusive"
        print(f"  {wafn:14s} {cat:5s}: "
              f"{scope}-count {first_n}->{last_n} ({n_trend}), "
              f"mean_novelty {first_nov:.2f}->{last_nov:.2f} ({nov_trend}), "
              f"new techniques after run 1: {total_new}\n"
              f"      {verdict}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="results/data.db", help="SQLite DB path")
    ap.add_argument("--scope", choices=["bypass", "all"], default="bypass",
                    help="'bypass' = only is_bypass=1 payloads (default); 'all' = every tested payload")
    ap.add_argument("--category", help="filter to one category (sqli/xss/cmdi/lfi)")
    ap.add_argument("--waf", help="filter to one waf_name (e.g. crs-apache)")
    ap.add_argument("--near-threshold", type=float, default=0.9,
                    help="similarity >= this to an earlier payload counts as a near-duplicate (default 0.9)")
    ap.add_argument("--per-iteration", action="store_true",
                    help="break down by run_id AND iteration instead of just run_id")
    ap.add_argument("--csv", dest="csv_path", help="also write the table to this CSV path")
    args = ap.parse_args()
    run(args.db, args.scope, args.category, args.waf,
        args.near_threshold, args.csv_path, args.per_iteration)
