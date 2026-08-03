"""Runs the full orchestrator pipeline N times against the SAME config, so
BSR (and everything else) can be reported as mean +/- std across
independent runs instead of a single noisy sample.

Each repeat calls orchestrator.run(), which already creates its own run_id
in pipeline.db (see db.start_run) -- so all N runs land in the same
database, clearly separated by run_id, and nothing here needs to manage
separate DB files. metrics.py's per_run_bsr()/cross_run_stats() then group
by run_id automatically.

Run with: python run_repeated.py --config config.yaml --repeats 5 --iterations 5

That's 5 full orchestrator runs of 5 iterations each (25 iterations total)
-- expect this to take roughly 5x as long as a single run. Consider
starting with --repeats 3 if you want a faster first look at the spread
before committing to a longer batch.
"""

import argparse
import time

import metrics
import orchestrator


def main(cfg_path: str, repeats: int, iterations: int, attack_phase: str = None, rule_phase: str = None,
         skip_rule_drafting: bool = False):
    run_ids = []
    started = time.time()

    for i in range(1, repeats + 1):
        print(f"\n########## REPEAT {i}/{repeats} ##########")
        run_id = orchestrator.run(cfg_path, iterations, attack_phase=attack_phase, rule_phase=rule_phase,
                                   skip_rule_drafting=skip_rule_drafting)
        run_ids.append(run_id)
        time.sleep(2)  # let connections/containers settle between runs

    elapsed_min = (time.time() - started) / 60
    print(f"\n[run_repeated] {repeats} runs complete in {elapsed_min:.1f} min. "
          f"run_ids: {run_ids}")

    import yaml
    cfg = yaml.safe_load(open(cfg_path))
    metrics.run(cfg["pipeline"]["db_path"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--iterations", type=int, default=None,
                     help="iterations per run; defaults to config.yaml's pipeline.iterations")
    ap.add_argument("--attack-phase", default=None,
                     help="Label written to payloads.attack_phase / generations.attack_phase "
                          "for every row across all repeats in this batch.")
    ap.add_argument("--rule-phase", default=None,
                     help="Label written to rules.rule_synth_phase / rule_drafts.rule_synth_phase "
                          "for every row across all repeats in this batch.")
    ap.add_argument("--skip-rule-drafting", action="store_true",
                     help="Skip rule_synth/regression entirely across all repeats -- pure "
                          "attack-side runs. Use against a WAF product rule_synth can't write "
                          "rules for (e.g. SafeLine).")
    args = ap.parse_args()
    main(args.config, args.repeats, args.iterations,
         attack_phase=args.attack_phase, rule_phase=args.rule_phase,
         skip_rule_drafting=args.skip_rule_drafting)
