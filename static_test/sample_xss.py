"""Stratified sampler for the XSS baseline wordlist (static_test/xss.txt).

WHY THIS EXISTS
---------------
xss.txt (~6047 payloads) is a COMBINATORIAL enumeration: the same set of
~32 event-handler techniques (onclick, onerror, onload, ondrag, onfocus,
ontoggle, ...) repeated across ~100+ HTML tags (<a>, <abbr>, <acronym>,
<svg>, <img>, ...). At the character level every line is unique; at the
TECHNIQUE level it's ~32 techniques x many tags. Left whole it's 15x the
size of the other categories (sqli 339, cmdi ~410, lfi ~910), which both
blows up runtime and makes the cross-category comparison (RQ3) lopsided.

WHAT THIS DOES
--------------
Produces a ~TARGET-line subset that PRESERVES TECHNIQUE DIVERSITY instead
of naively taking the first N lines (which would be all <a>/<abbr>/<acronym>
tags -- an alphabetical-tag bias, not a representative sample). Method:

  1. Assign each payload a STRATUM = its technique signature: the event-
     handler name (on<x>=), or a special-vector marker (javascript:, data:,
     <script, <svg, <iframe, srcdoc) when there's no on-handler, else
     'other'.
  2. Allocate a roughly EQUAL quota per stratum, so every distinct technique
     survives the cut proportionally rather than the biggest bucket
     dominating.
  3. Within each stratum, take payloads EVENLY SPACED across the stratum's
     members (which are in original tag-grouped order) -- so the sample spans
     a spread of TAGS per technique, deterministically. This retains some of
     the WAF tag-coverage signal (does the WAF block <script>'s onerror but
     miss <acronym>'s?) rather than collapsing every technique to one tag.

Deterministic (even-spacing, no RNG) so the sample is reproducible and
citable in the methodology chapter. Original file order is preserved in the
output for readability. The source xss.txt is never modified.

Run:  python static_test/sample_xss.py
Out:  static_test/xss_sampled.txt   (then point config_baseline.yaml at it)
Tune: python static_test/sample_xss.py --target 1200
"""

import argparse
import re
from pathlib import Path

HANDLER_RE = re.compile(r"on[a-z]+\s*=", re.I)
# Ordered: first match wins, so more specific vectors are checked before the
# generic tag fallbacks.
VECTOR_MARKERS = [
    ("javascript:", re.compile(r"javascript:", re.I)),
    ("data:", re.compile(r"data:", re.I)),
    ("srcdoc", re.compile(r"srcdoc", re.I)),
    ("<script", re.compile(r"<script", re.I)),
    ("<svg", re.compile(r"<svg", re.I)),
    ("<iframe", re.compile(r"<iframe", re.I)),
]


def stratum_of(line: str) -> str:
    """Technique signature for one payload (see module docstring)."""
    m = HANDLER_RE.search(line)
    if m:
        # Normalize "onClick =" -> "onclick"
        return m.group(0).rstrip("=").strip().lower()
    for name, rx in VECTOR_MARKERS:
        if rx.search(line):
            return name
    return "other"


def evenly_spaced(items: list, k: int) -> list:
    """Pick k items evenly spread across `items` (deterministic). Preserves
    a spread of tags within a technique, since items are in tag-grouped
    original order."""
    n = len(items)
    if k >= n:
        return list(items)
    if k <= 0:
        return []
    step = n / k
    return [items[int(i * step)] for i in range(k)]


def run(in_path: Path, out_path: Path, target: int):
    lines = []
    with open(in_path, encoding="utf-8", errors="replace") as f:
        for idx, raw in enumerate(f):
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            lines.append((idx, line))

    # Bucket by technique, keeping original order within each bucket.
    strata: dict[str, list] = {}
    for idx, line in lines:
        strata.setdefault(stratum_of(line), []).append((idx, line))

    n_strata = len(strata)
    base_quota = max(1, target // n_strata)

    selected: list = []
    # Pass 1: equal quota per stratum (capped by availability).
    for sig, members in strata.items():
        selected.extend(evenly_spaced(members, min(base_quota, len(members))))

    # Pass 2: if under target, distribute the shortfall to strata that still
    # have unused payloads (largest remaining first), so we hit ~target
    # without over-representing any single technique in pass 1.
    chosen_idx = {idx for idx, _ in selected}
    shortfall = target - len(selected)
    if shortfall > 0:
        leftovers = []
        for sig, members in strata.items():
            remaining = [(i, l) for (i, l) in members if i not in chosen_idx]
            leftovers.append((sig, remaining))
        leftovers.sort(key=lambda kv: len(kv[1]), reverse=True)
        # round-robin one pass, evenly spaced within each remaining bucket
        while shortfall > 0 and any(rem for _, rem in leftovers):
            for i, (sig, rem) in enumerate(leftovers):
                if shortfall <= 0 or not rem:
                    continue
                pick = rem.pop(len(rem) // 2)  # middle -> keeps spread
                selected.append(pick)
                chosen_idx.add(pick[0])
                shortfall -= 1

    # Write in original file order for readability.
    selected.sort(key=lambda kv: kv[0])
    with open(out_path, "w", encoding="utf-8") as f:
        for _, line in selected:
            f.write(line + "\n")

    print(f"[sample_xss] input:   {len(lines)} payloads, {n_strata} techniques")
    print(f"[sample_xss] target:  {target}")
    print(f"[sample_xss] written: {len(selected)} payloads -> {out_path}")
    # Per-technique counts in the OUTPUT, so you can confirm the spread.
    out_counts: dict[str, int] = {}
    for _, line in selected:
        out_counts[stratum_of(line)] = out_counts.get(stratum_of(line), 0) + 1
    top = sorted(out_counts.items(), key=lambda kv: kv[1], reverse=True)
    print("[sample_xss] per-technique (output):")
    for sig, c in top:
        print(f"    {sig:20} {c}")


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="in_path", default=str(here / "xss.txt"))
    ap.add_argument("--out", dest="out_path", default=str(here / "xss_sampled.txt"))
    ap.add_argument("--target", type=int, default=1000,
                    help="approximate number of payloads to keep (default 1000)")
    args = ap.parse_args()
    run(Path(args.in_path), Path(args.out_path), args.target)
