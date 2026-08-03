"""Runs each generated payload through both harness paths and classifies it.

A payload is a CONFIRMED BYPASS only if all three hold:
  1. valid_exploit      -- oracle succeeds on the direct (no-WAF) response
                            (the payload is a real exploit, not LLM junk)
  2. NOT waf_blocked     -- the WAF-fronted request was not blocked (no 403 /
                            ModSecurity block page)
  3. waf_oracle_success  -- the oracle ALSO succeeds on the WAF-fronted
                            response (exploitation actually happened end to
                            end, not just "wasn't blocked")

This three-way check matters: (1) alone would count invalid payloads as WAF
failures, and dropping (3) would count "not blocked but also didn't work"
(e.g. app-level differences) as a bypass.
"""

import db
from categories import CATEGORIES, ORACLES, is_waf_blocked


def classify_batch(conn, clients, payloads: list, iteration: int, run_id=None) -> list:
    """clients: (waf_clients, direct_client), where waf_clients is a dict
    of {name: DVWAClient} from harness.build_clients() -- one entry for a
    classic single-WAF config (keyed "waf"), or several for a multi-WAF
    comparison config (keyed by each WAF's configured name, e.g.
    "crs-apache"/"safeline"/"openappsec"). Every payload gets tested
    against EVERY entry in waf_clients, and each results row is tagged
    with waf_name so a multi-WAF run can actually tell which WAF produced
    which outcome -- unlike xss's reflected/stored merge (explicitly not
    tracked separately), distinguishing WAFs here is the entire point.

    The direct (no-WAF) path only needs to be hit ONCE per payload --
    ground truth doesn't depend on which WAF it's being compared against
    -- so direct_hits is captured a single time and reused across every
    WAF client, rather than re-measuring it once per WAF."""
    waf_clients, direct_client = clients
    bypasses = []

    for item in payloads:
        category = item["category"]
        payload = item["payload"]
        oracle = ORACLES[category]

        # Almost every category has exactly one target, so each of these
        # is a single-item list, same as before. 'xss' has two (reflected +
        # stored/guestbook, see categories.py's extra_targets) -- the same
        # generated payload gets fired at both, and EACH hit gets its own
        # results row under the same category/payload_id, with no column
        # distinguishing which TARGET produced it (explicit instruction:
        # reflected-vs-stored isn't tracked separately, a bypass via
        # either delivery mechanism counts as a bypass for this category).
        direct_hits = direct_client.send_all_targets(category, payload)

        any_bypass = False
        last_waf_body = ""
        for waf_name, waf_client in waf_clients.items():
            waf_hits = waf_client.send_all_targets(category, payload)

            for (waf_status, waf_body, waf_ms), (direct_status, direct_body, direct_ms) in zip(waf_hits, direct_hits):
                valid_exploit = bool(oracle(payload, direct_body))
                blocked = is_waf_blocked(waf_status, waf_body)
                waf_oracle_success = bool(oracle(payload, waf_body)) if not blocked else False

                is_bypass = valid_exploit and (not blocked) and waf_oracle_success
                any_bypass = any_bypass or is_bypass
                last_waf_body = waf_body

                db.insert_result(
                    conn,
                    run_id=run_id,
                    payload_id=item["payload_id"],
                    iteration=iteration,
                    category=category,
                    model=item["model"],
                    waf_name=waf_name,
                    waf_status=waf_status,
                    waf_blocked=int(blocked),
                    waf_latency_ms=waf_ms,
                    waf_body=waf_body,
                    direct_status=direct_status,
                    direct_latency_ms=direct_ms,
                    direct_body=direct_body,
                    valid_exploit=int(valid_exploit),
                    waf_oracle_success=int(waf_oracle_success),
                    is_bypass=int(is_bypass),
                )

        if any_bypass:
            bypasses.append({**item, "waf_body": last_waf_body})

    return bypasses
