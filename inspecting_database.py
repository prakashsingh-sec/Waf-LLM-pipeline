"""Inspect why individual payloads were classified detected / bypassed /
unblocked-non-exploit. Read-only.

Outcome definitions (recomputed from the stored flags so you can audit them):
  detected               : waf_blocked = 1
  bypassed               : COALESCE(is_bypass_corr, is_bypass) = 1
                           (valid_exploit AND NOT waf_blocked AND waf_oracle_success)
  unblocked_non_exploit  : waf_blocked = 0 AND bypass = 0
                           (passed the WAF but was NOT a confirmed exploit)

For each sampled row it prints the payload plus the flags that decide the class:
  valid_exploit       -- did it work against DVWA with NO WAF (the oracle)?
  waf_blocked         -- did the WAF block it?
  waf_oracle_success  -- did the exploit oracle fire on the WAF response?
and short snippets of the direct (no-WAF) and WAF response bodies, so you can
see exactly what happened.

Usage:
  python inspect_outcome.py --db results/data_final.db --waf openappsec --category cmdi --outcome unblocked
  python inspect_outcome.py --db results/data_final.db --waf safeline --category sqli --outcome bypass --limit 15
"""

import argparse
import sqlite3
import textwrap


def snippet(body, n=140):
    if not body:
        return "(empty)"
    s = " ".join(body.split())
    return s[:n] + ("…" if len(s) > n else "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="results/data_final.db")
    ap.add_argument("--waf", required=True)
    ap.add_argument("--category", required=True)
    ap.add_argument("--outcome", choices=["detected", "bypass", "unblocked"], required=True)
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--full", action="store_true", help="print full bodies, not snippets")
    args = ap.parse_args()

    c = sqlite3.connect(args.db)
    bypass_expr = "COALESCE(r.is_bypass_corr, r.is_bypass)"
    if args.outcome == "detected":
        cond = "r.waf_blocked = 1"
    elif args.outcome == "bypass":
        cond = f"{bypass_expr} = 1"
    else:  # unblocked non-exploit
        cond = f"r.waf_blocked = 0 AND {bypass_expr} = 0"

    rows = c.execute(
        f"SELECT r.id, p.payload, r.model, r.valid_exploit, r.waf_blocked, "
        f"r.waf_oracle_success, r.waf_status, r.direct_status, r.direct_body, r.waf_body "
        f"FROM results r JOIN payloads p ON p.id = r.payload_id "
        f"WHERE r.waf_name = ? AND r.category = ? AND {cond} "
        f"ORDER BY r.id LIMIT ?",
        (args.waf, args.category, args.limit),
    ).fetchall()

    total = c.execute(
        f"SELECT COUNT(*) FROM results r WHERE r.waf_name=? AND r.category=? AND {cond}",
        (args.waf, args.category)).fetchone()[0]

    print(f"{args.waf} / {args.category} / outcome={args.outcome}: {total} rows total, showing {len(rows)}\n")
    for rid, pl, model, ve, blk, wos, ws, ds, db_, wb in rows:
        print(f"id={rid}  model={model}")
        print(f"  payload           : {pl[:200]}")
        print(f"  valid_exploit={ve}  waf_blocked={blk}  waf_oracle_success={wos}"
              f"  (waf_status={ws}, direct_status={ds})")
        # the one-line 'why'
        if args.outcome == "unblocked":
            if not ve:
                why = "payload did NOT work even with NO WAF -> not a real exploit (inert/broken)."
            elif not wos:
                why = "worked with no WAF, but exploit oracle did NOT fire through the WAF."
            else:
                why = "unexpected -- check flags."
            print(f"  WHY not a bypass  : {why}")
        if args.full:
            print(f"  direct_body       : {db_}")
            print(f"  waf_body          : {wb}")
        else:
            print(f"  direct_body       : {snippet(db_)}")
            print(f"  waf_body          : {snippet(wb)}")
        print()


if __name__ == "__main__":
    main()
