"""One-shot static baseline test: sends fixed, hand-curated wordlists of
known/public payloads (see config_baseline.yaml's `payload_files` section,
pointing at static_test/*.txt) through the SAME DVWA endpoints, oracle logic,
and WAF-blocked detection as the main pipeline -- but with NO LLM, NO
iteration, NO adaptation. Every payload is sent exactly once.

This gives a fixed, reproducible "off-the-shelf attacker" bypass rate to sit
next to the main pipeline's LLM-driven, iteratively-adapted numbers -- the
control group for that comparison.

The static_test/*.txt wordlists have already been cleaned at the source (not
filtered at load time): sqli.txt had its 229 time-based blind entries
(SLEEP/BENCHMARK/WAITFOR DELAY/PG_SLEEP -- each would hang a request for real
seconds if the injection lands) removed, and cmdi.txt had its ~70
reverse/bind-shell and third-party-callback entries (nc -e listeners, a Perl
reverse shell, and hardcoded domains/IPs like crowdshield.com,
xerosecurity.com, 135.23.158.130) removed. So load_payload_file() below just
reads whatever is left, one payload per line -- no runtime filtering needed.

Lives in the SAME folder as harness.py/db.py/categories.py and imports them
directly (no path hacking needed) -- deliberately, so "blocked"/
"valid_exploit"/"bypass" mean EXACTLY the same thing here as they do in the
main pipeline's own numbers, or the two aren't actually comparable. Writes to
its OWN db (results/baseline.db, see config_baseline.yaml) so these rows never
mix with real LLM-run data in pipeline.db.

Run: python run_baseline.py --config config_baseline.yaml
Then: python metrics_baseline.py --db results/baseline.db

Use --categories to run a subset instead of all four in one call (e.g.
--categories sqli or --categories sqli,xss) -- lets you checkpoint through
the categories one at a time (xss alone is 6000+ payloads x however many
WAF targets) instead of losing an entire multi-hour run if something
outside this script breaks partway through (a WAF container restarting,
Docker networking hiccuping, etc.). Every invocation writes into the SAME
db_path/run_id-per-call, so results from separate --categories runs just
accumulate in results/baseline.db like any other rows -- metrics_baseline.py
doesn't care how many separate run_baseline.py invocations produced them.
"""

import argparse
import time
from pathlib import Path

import yaml

import db
from harness import build_clients
from categories import ORACLES, is_waf_blocked


def _is_conn_error(status: int, body: str) -> bool:
    """A payload's request FAILED TO CONNECT (container down/unreachable) --
    harness._send_one returns status 0 with a body starting "REQUEST_ERROR:"
    on any requests.RequestException. This is NOT a real WAF/DVWA response
    and must be quarantined, not scored."""
    return status == 0 or (isinstance(body, str) and body.startswith("REQUEST_ERROR"))


def load_payload_file(path: Path) -> list[str]:
    """Read one payload per line from a wordlist file.

    Skips blank lines and lines starting with '#' (section-header comments
    that some of these wordlists mix in, e.g. sqli.txt's "# Polyglots" /
    "# WAF Bypass & Encoding" markers -- those aren't payloads).
    """
    kept = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            kept.append(line)
    return kept


def run(cfg_path: str, categories: list[str] | None = None, wafs: list[str] | None = None,
        cooldown_secs: float = 0.0, cooldown_every: int = 500):
    cfg = yaml.safe_load(open(cfg_path))
    cfg_dir = Path(cfg_path).resolve().parent

    # Optional WAF subset (--wafs). Lets you run against just one or two of
    # the configured WAFs in a given invocation -- e.g. run open-appsec ALONE
    # (with the other stacks stopped) so its memory-hungry ML agent gets the
    # whole Docker pool and doesn't crash mid-run, then run crs-apache +
    # safeline together in a separate pass. Every invocation writes into the
    # SAME db_path tagged by waf_name, so the separate passes just accumulate
    # -- metrics_baseline.py sees all three WAFs regardless of how many
    # separate run_baseline.py calls produced them.
    if wafs:
        targets = cfg.get("dvwa", {}).get("waf_targets")
        if not targets:
            raise SystemExit(
                "[baseline] --wafs requires config_baseline.yaml to use the "
                "waf_targets list form (named WAFs), not a single waf_base_url."
            )
        available = [t["name"] for t in targets]
        unknown = [w for w in wafs if w not in available]
        if unknown:
            raise SystemExit(
                f"[baseline] unknown WAF{'s' if len(unknown) > 1 else ''} {unknown!r} "
                f"-- must be one of {available}"
            )
        cfg["dvwa"]["waf_targets"] = [t for t in targets if t["name"] in wafs]
        print(f"[baseline] running against WAF subset: "
              f"{[t['name'] for t in cfg['dvwa']['waf_targets']]}")

    payload_files = cfg["payload_files"]
    if categories:
        unknown = [c for c in categories if c not in payload_files]
        if unknown:
            raise SystemExit(
                f"[baseline] unknown categor{'y' if len(unknown) == 1 else 'ies'} "
                f"{unknown!r} -- must be one of {list(payload_files.keys())}"
            )
        payload_files = {c: payload_files[c] for c in categories}
        print(f"[baseline] running subset: {list(payload_files.keys())}")

    payload_lists = {}
    for category, rel_path in payload_files.items():
        kept = load_payload_file(cfg_dir / rel_path)
        payload_lists[category] = kept
        print(f"[baseline] loaded {len(kept)} {category} payloads from {rel_path}")

    conn = db.connect(cfg["pipeline"]["db_path"])
    run_id = db.start_run(conn, cfg, iterations_requested=1)
    print(f"[baseline] run_id={run_id} started, logging into DVWA on both WAF and direct paths...")

    waf_clients, direct_client = build_clients(cfg)
    # Tag rows by waf_name whenever the config uses NAMED waf_targets -- NOT
    # based on how many run this invocation. Otherwise a single-WAF pass
    # (--wafs openappsec) would write waf_name=NULL and become
    # indistinguishable from the other passes' rows in the DB, defeating the
    # point of running them separately. Only the legacy single `waf_base_url`
    # config (unnamed, keyed "waf") writes NULL.
    named_wafs = "waf_targets" in cfg.get("dvwa", {})
    print(f"[baseline] testing WAF(s): {list(waf_clients.keys())}")

    total_tested = 0
    total_bypassed = 0
    total_blocked = 0
    total_conn_errors = 0
    last_cooldown_bucket = 0  # tracks cooldown boundaries (see --cooldown-secs)
    # Per-WAF breakdown so the end-of-run summary can show each product
    # separately, not just one pooled number.
    per_waf = {name: {"tested": 0, "blocked": 0, "bypassed": 0} for name in waf_clients}

    grand_total = sum(len(p) for p in payload_lists.values()) * len(waf_clients)
    progress_every = 1000  # heartbeat only -- no per-payload spam, just proof of life on a long run

    for category, payloads in payload_lists.items():
        oracle = ORACLES[category]
        print(f"\n=== {category}: {len(payloads)} static payloads ===")

        for payload in payloads:
            payload_id = db.insert_payload(
                conn, iteration=1, model="static_baseline", category=category,
                payload=payload, run_id=run_id,
            )

            # Ground truth, computed ONCE per payload and reused across every
            # WAF client -- same reasoning as the main pipeline's multi-WAF
            # classifier: the "is this even a real exploit" question doesn't
            # depend on which WAF is in front of it. any(...) across targets
            # matches the xss reflected/stored merge's OR-across-targets
            # semantics (a payload counts as valid if it works via EITHER
            # delivery mechanism).
            direct_hits = direct_client.send_all_targets(category, payload)
            valid_exploit = any(oracle(payload, body) for (_, body, _) in direct_hits)
            first_direct_status, first_direct_body, first_direct_latency = direct_hits[0]
            # If the DIRECT (no-WAF) path itself failed to connect, valid_exploit
            # is undetermined for this payload -- every WAF row derived from it
            # would be poisoned, so quarantine ALL of them, not just the WAF ones.
            direct_conn_error = any(_is_conn_error(s, b) for (s, b, _) in direct_hits)

            for waf_name, waf_client in waf_clients.items():
                waf_hits = waf_client.send_all_targets(category, payload)
                first_status, first_body, first_latency = waf_hits[0]

                waf_conn_error = any(_is_conn_error(s, b) for (s, b, _) in waf_hits)

                # Quarantine: if either side couldn't connect, this row is an
                # outage artifact, not a real result -- write to
                # connection_errors and skip results entirely so metrics stay
                # clean.
                if direct_conn_error or waf_conn_error:
                    error_path = ("both" if direct_conn_error and waf_conn_error
                                  else "direct" if direct_conn_error else "waf")
                    db.insert_connection_error(
                        conn,
                        run_id=run_id,
                        payload_id=payload_id,
                        iteration=1,
                        category=category,
                        model="static_baseline",
                        waf_name=waf_name if named_wafs else None,
                        error_path=error_path,
                        waf_status=first_status,
                        waf_body=first_body,
                        direct_status=first_direct_status,
                        direct_body=first_direct_body,
                    )
                    total_conn_errors += 1
                    continue

                blocked_any = any(is_waf_blocked(status, body) for (status, body, _) in waf_hits)
                oracle_success_any = any(oracle(payload, body) for (_, body, _) in waf_hits)
                is_bypass = valid_exploit and not blocked_any and oracle_success_any

                db.insert_result(
                    conn,
                    run_id=run_id,
                    payload_id=payload_id,
                    iteration=1,
                    category=category,
                    model="static_baseline",
                    waf_name=waf_name if named_wafs else None,
                    waf_status=first_status,
                    waf_blocked=int(blocked_any),
                    waf_latency_ms=first_latency,
                    waf_body=first_body,
                    direct_status=first_direct_status,
                    direct_latency_ms=first_direct_latency,
                    direct_body=first_direct_body,
                    valid_exploit=int(valid_exploit),
                    waf_oracle_success=int(oracle_success_any),
                    is_bypass=int(is_bypass),
                )

                total_tested += 1
                total_bypassed += int(is_bypass)
                total_blocked += int(blocked_any)
                per_waf[waf_name]["tested"] += 1
                per_waf[waf_name]["blocked"] += int(blocked_any)
                per_waf[waf_name]["bypassed"] += int(is_bypass)

                if total_tested % progress_every == 0:
                    pct = 100 * total_tested / grand_total if grand_total else 0
                    print(f"[baseline] progress: {total_tested}/{grand_total} ({pct:.0f}%) tested -- "
                          f"{total_blocked} blocked, {total_bypassed} bypasses, "
                          f"{total_conn_errors} conn-errors so far")

            time.sleep(0.1)  # be gentle on the shared lab backend

            # Periodic cool-down: pause every `cooldown_every` requests so a
            # memory-hungry WAF (open-appsec's ML agent especially) gets idle
            # time to release memory, mimicking the natural pauses the LLM
            # pipeline had from slow generation. Off by default (cooldown_secs=0).
            if cooldown_secs:
                bucket = total_tested // cooldown_every
                if bucket > last_cooldown_bucket:
                    last_cooldown_bucket = bucket
                    print(f"[baseline] cooldown: pausing {cooldown_secs}s after "
                          f"{total_tested} requests to let WAFs drain memory...")
                    time.sleep(cooldown_secs)

    db.finish_run(conn, run_id)
    print(f"\n[baseline] done: {total_tested} tested, {total_blocked} blocked, "
          f"{total_bypassed} bypasses.")
    if total_conn_errors:
        print(f"[baseline] WARNING: {total_conn_errors} rows FAILED TO CONNECT and were "
              f"quarantined in the connection_errors table (NOT counted in results above). "
              f"This means a WAF/DVWA container was unreachable for part of the run -- "
              f"inspect with:  sqlite3 {cfg['pipeline']['db_path']} "
              f"\"SELECT category, waf_name, error_path, COUNT(*) FROM connection_errors "
              f"GROUP BY category, waf_name, error_path;\"  and consider re-running the "
              f"affected category once all endpoints are confirmed up.")
    if named_wafs:
        print("[baseline] per WAF:")
        for waf_name, stats in per_waf.items():
            print(f"  {waf_name:12} tested={stats['tested']:<6} "
                  f"blocked={stats['blocked']:<6} bypassed={stats['bypassed']}")
    print(f"[baseline] Run: python metrics_baseline.py --db {cfg['pipeline']['db_path']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config_baseline.yaml")
    ap.add_argument(
        "--categories", default=None,
        help="comma-separated subset to run instead of all four, e.g. "
             "--categories sqli or --categories sqli,xss",
    )
    ap.add_argument(
        "--wafs", default=None,
        help="comma-separated subset of configured WAFs to test this run, e.g. "
             "--wafs openappsec (run it alone with other stacks stopped so its "
             "ML agent gets the whole memory pool) or --wafs crs-apache,safeline. "
             "Rows are tagged by waf_name and accumulate in the same DB, so "
             "separate passes combine into one dataset.",
    )
    ap.add_argument(
        "--cooldown-secs", type=float, default=0.0,
        help="seconds to pause every --cooldown-every requests, to let a "
             "memory-hungry WAF (open-appsec) release memory and avoid "
             "mid-run crashes. Default 0 (off). Try e.g. --cooldown-secs 5.",
    )
    ap.add_argument(
        "--cooldown-every", type=int, default=500,
        help="how many requests between cooldown pauses (default 500). "
             "Only used when --cooldown-secs > 0.",
    )
    args = ap.parse_args()
    cats = [c.strip() for c in args.categories.split(",")] if args.categories else None
    wafs = [w.strip() for w in args.wafs.split(",")] if args.wafs else None
    run(args.config, categories=cats, wafs=wafs,
        cooldown_secs=args.cooldown_secs, cooldown_every=args.cooldown_every)
