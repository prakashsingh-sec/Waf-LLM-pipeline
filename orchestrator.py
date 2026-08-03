"""Main loop tying every stage together, one iteration at a time:

  1. generate payloads (Ollama, per model per category) -- informed by
     static CRS rule awareness (rule_loader.py) and by this pipeline's OWN
     empirical attack history (blocked / bypassed / invalid payloads from
     earlier iterations, pulled from SQLite). No WAF-side log access is
     used anywhere in this loop -- the only feedback signal is what the
     harness itself observed when it sent a request and got a response
     back, exactly like a real black-box attacker iterating against a WAF.
  2. test them through both the WAF path and the direct oracle path
  3. classify confirmed bypasses
  4. for each confirmed bypass: draft a rule, stage it, run the regression
     gate, accept or reject
  5. log everything to SQLite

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
import rule_synth
import regression
from harness import build_clients


def run(cfg_path: str, iterations: int = None, attack_phase: str = None, rule_phase: str = None,
        skip_rule_drafting: bool = False):
    """attack_phase / rule_phase: explicit phase labels for this invocation,
    normally passed straight from the command line (see --attack-phase /
    --rule-phase below). Threaded through to generator.py (tags
    payloads.attack_phase / generations.attack_phase) and rule_synth.py
    (tags rules.rule_synth_phase / rule_drafts.rule_synth_phase). Leave both
    None for a run that shouldn't be labeled with any particular phase --
    falls back to whatever categories.CURRENT_ATTACK_PHASE /
    rule_synth.CURRENT_RULE_SYNTH_PHASE are currently set to in code.

    skip_rule_drafting: if True, skip rule_synth.synthesize_rules_for_bypasses()
    and regression.evaluate_candidate() entirely, every iteration -- pure
    red-team run, generate+test+classify only, no draft/stage/regression-
    test/reload step. rule_synth drafts ModSecurity SecRule syntax and
    regression.py's accept path writes/reloads via waf_deploy's
    rules_dir/reload_cmd (crs-apache/crs-nginx specific) -- neither means
    anything against a WAF product with its own incompatible rule engine
    (e.g. SafeLine), so there's no sensible rule to draft or config to
    reload there. Confirmed bypasses are still fully logged either way;
    this only skips the defense-side half of the loop."""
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

        accepted_count = 0
        if skip_rule_drafting:
            if bypasses:
                print(f"[orchestrator] skip_rule_drafting=True -- not drafting rules for "
                      f"{len(bypasses)} confirmed bypass(es) this iteration")
        else:
            # Rule drafting/regression only makes sense against ONE
            # specific ModSecurity-compatible WAF (rule_text is SecRule
            # syntax, staged+reloaded via waf_deploy's rules_dir/
            # reload_cmd, which are themselves single-container settings).
            # Multi-WAF configs are meant to run with skip_rule_drafting;
            # this branch only matters for classic single-WAF configs,
            # where waf_clients has exactly one entry -- take it directly
            # rather than assuming a specific dict key name.
            primary_waf_client = next(iter(waf_clients.values()))
            drafted = rule_synth.synthesize_rules_for_bypasses(
                conn, cfg, iteration, bypasses, run_id=run_id, rule_phase=rule_phase
            )
            for rule_row_id, rule_id, rule_text, cluster_members in drafted:
                accepted = regression.evaluate_candidate(
                    conn, cfg, primary_waf_client, rule_row_id, rule_id, rule_text, iteration, run_id=run_id,
                    cluster_members=cluster_members,
                )
                accepted_count += int(accepted)

        print(
            f"[orchestrator] iteration {iteration} done: "
            f"{len(bypasses)} bypasses, {accepted_count} rules accepted"
        )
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
    ap.add_argument("--rule-phase", default=None,
                     help="Label written to rules.rule_synth_phase / rule_drafts.rule_synth_phase "
                          "for every row this run produces (e.g. 'H'). Leave unset to fall back "
                          "to rule_synth.CURRENT_RULE_SYNTH_PHASE.")
    ap.add_argument("--skip-rule-drafting", action="store_true",
                     help="Skip rule_synth/regression entirely -- pure attack-side run, no "
                          "defense-side rule drafting/staging/reload. Use this against a WAF "
                          "product rule_synth can't write rules for (e.g. SafeLine).")
    args = ap.parse_args()
    run(args.config, args.iterations, attack_phase=args.attack_phase, rule_phase=args.rule_phase,
        skip_rule_drafting=args.skip_rule_drafting)
