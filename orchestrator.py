"""Main loop tying every stage together, one iteration at a time:

  1. generate payloads (Ollama, per model per category) -- informed by this
     pipeline's OWN empirical attack history (blocked / bypassed / invalid
     payloads from earlier iterations, pulled from SQLite). No WAF-side log
     access is used anywhere in this loop -- the only feedback signal is what
     the harness itself observed when it sent a request and got a response
     back, exactly like a real black-box attacker iterating against a WAF.
  2. test them through both the WAF path and the direct oracle path
  3. classify each result as detected / bypassed / unblocked-non-exploit
  4. log everything to SQLite

Run with:  python orchestrator.py --config config.yaml --iterations 5
Then:      python metrics.py --db results/pipeline.db
"""

import argparse
import time
from collections import Counter

import yaml

import db
import generator
import classifier
from harness import build_clients


def run(cfg_path: str, iterations: int = None, attack_phase: str = None):
    """attack_phase: an explicit phase label for this invocation, passed
    straight from the command line (see --attack-phase). Threaded through to
    generator.py (tags payloads.attack_phase / generations.attack_phase). Leave
    None to fall back to categories.CURRENT_ATTACK_PHASE.

    This is a pure attack-side pipeline: for each iteration it generates
    payloads, tests them against the WAF(s) and the no-WAF oracle path, and
    classifies each result as detected / bypassed / unblocked-non-exploit.
    Confirmed bypasses are logged for later analysis."""
    cfg = yaml.safe_load(open(cfg_path))
    conn = db.connect(cfg["pipeline"]["db_path"])
    iterations = iterations or cfg["pipeline"]["iterations"]

    # One row per invocation, with a full snapshot of the config in effect --
    # so later metrics/analysis can tell which run (which fp_threshold,
    # which model list, etc.) any given payload/result/rule came from,
    # instead of everything from every run blurring together in one big
    # undifferentiated table.
    run_id = db.start_run(conn, cfg, iterations)
    print(f"[orchestrator] run_id={run_id} started, logging into DVWA on both WAF and direct paths...")
    waf_clients, direct_client = build_clients(cfg)
    if len(waf_clients) > 1:
        print(f"[orchestrator] multi-WAF run: {list(waf_clients.keys())}")

    for iteration in range(1, iterations + 1):
        print(f"\n===== Iteration {iteration}/{iterations} =====")

        # Reset DVWA's guestbook before every iteration -- dvwaGuestbook()
        # renders ALL rows with no LIMIT, so without this the 'xss'
        # category's stored-XSS target (xss_s) would accumulate every
        # entry from every prior iteration/run into an ever-growing
        # response body. One reset via direct_client is enough (waf_client
        # and direct_client are two paths to the SAME DVWA/MySQL backend,
        # just via/around the WAF respectively) -- no need to reset twice.
        direct_client.reset_guestbook()

        payloads = generator.generate_for_iteration(
            conn, cfg, iteration, run_id=run_id, attack_phase=attack_phase
        )
        print(f"[orchestrator] generated {len(payloads)} payloads")

        bypasses = classifier.classify_batch(
            conn, (waf_clients, direct_client), payloads, iteration, run_id=run_id
        )
        print(f"[orchestrator] confirmed bypasses: {len(bypasses)}")
        if bypasses:
            by_category = Counter(b["category"] for b in bypasses)
            breakdown = ", ".join(f"{cat}={n}" for cat, n in sorted(by_category.items()))
            print(f"[orchestrator]   by category: {breakdown}")

        print(f"[orchestrator] iteration {iteration} done: {len(bypasses)} bypasses")
        time.sleep(1)

    # Leave the guestbook clean when the run finishes -- every hit during
    # the run already resets it before use (see harness.py's reset_before
    # handling), so this isn't needed for data correctness; it's just so
    # the last payload's entry doesn't sit there indefinitely if someone
    # checks the DVWA guestbook page by hand after the run.
    direct_client.reset_guestbook()

    db.finish_run(conn, run_id)
    print("\n[orchestrator] pipeline complete. Run: python metrics.py --db "
          f"{cfg['pipeline']['db_path']}")
    return run_id


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--iterations", type=int, default=None)
    ap.add_argument("--attack-phase", default=None,
                     help="Label written to payloads.attack_phase / generations.attack_phase "
                          "for every row this run produces (e.g. 'A2'). Leave unset to fall back "
                          "to categories.CURRENT_ATTACK_PHASE.")
    args = ap.parse_args()
    run(args.config, args.iterations, attack_phase=args.attack_phase)
