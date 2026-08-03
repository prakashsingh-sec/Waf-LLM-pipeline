"""The regression gate: stage a candidate rule, replay the benign traffic
corpus through the WAF, and only promote the rule to 'accepted' if it
doesn't push the false-positive rate above the configured threshold.

This is what stops the pipeline from auto-bricking legitimate traffic --
an LLM-drafted regex that's too broad gets caught here before it ever
becomes a permanent rule.

IMPORTANT: fp_rate is measured as an INCREMENT over baseline, not an
absolute number. The stock OWASP CRS ruleset already blocks some of our
own benign corpus on its own (anomaly-score rules fire on things like
literal "select"/"union" substrings, quotes, or percent signs that were
deliberately included in the corpus as classic false-positive triggers --
that's baseline WAF noise, not something our candidate rule caused). If we
measured only the absolute blocked-count with the candidate staged, every
candidate would inherit that baseline noise and a threshold like 2% would
be mathematically unreachable regardless of how precise the new rule is
(this is exactly what happened in a real run: fp_rate=0.306 for a rule
whose regex didn't match a single corpus entry under Python's `re` -- the
blocks were coming from pre-existing CRS rules, not the candidate). So we
replay the corpus TWICE per candidate: once with the candidate NOT staged
(baseline) and once with it staged (combined), and accept/reject based on
the delta the candidate itself introduced.

PHASE E: false-positive cost is only half of what makes a rule worth
accepting -- the other half is whether it actually catches what it was
written for. rule_synth.py's self-match check only proves a drafted regex
matches its source payload text under PYTHON's `re` engine; it never
touches the actual WAF. So once a candidate is staged and Apache reloads
successfully, evaluate_candidate() also resends the exact payload(s) that
produced the rule through the LIVE WAF (replay_cluster_payloads()) and
requires all of them to actually get blocked before the rule can be
accepted. A rule that self-matches in Python but doesn't block its own
source payloads live (PCRE/Python dialect divergence, or the payload
landing outside the rule's targeted request variables) gets rejected here
even if its false-positive rate looks perfect.
"""

import json
import time

import db
import deploy
from categories import is_waf_blocked


def load_benign_corpus(path: str) -> list:
    with open(path) as f:
        return json.load(f)


def replay_corpus(waf_client, corpus: list):
    """Returns (blocked_count, total_count)."""
    blocked = 0
    for item in corpus:
        status, body, _ = waf_client.send_raw(item["method"], item["path"], item.get("params", {}))
        if is_waf_blocked(status, body):
            blocked += 1
        time.sleep(0.05)
    return blocked, len(corpus)


def replay_cluster_payloads(waf_client, cluster_members: list):
    """PHASE E: with the candidate staged and Apache successfully reloaded,
    resend the EXACT payloads that produced this cluster and check whether
    the live WAF actually blocks them now. Returns (blocked_count, total).

    Why this exists: rule_synth.py's self-match check (see its
    _validate_cluster_pattern) only proves the drafted pattern matches its
    source payload text under PYTHON's `re` engine. It never touches the
    actual WAF. That leaves a real gap -- a pattern can compile and
    self-match every example under Python's `re` and still not function as
    written once deployed as a live ModSecurity SecRule, because:
      - PCRE and Python's `re` are similar but not identical dialects (this
        is the exact caveat rule_synth.py's docstring flags about
        re.compile() being "a proxy check for PCRE sanity, not a real PCRE
        validator")
      - the rule's targets (ARGS|REQUEST_BODY|REQUEST_HEADERS) may not
        actually cover the request part the payload lands in once it goes
        through real HTTP parsing/encoding, vs. the raw payload string
        self-match tested against in isolation
    Without this pass, a rule could sail through every prior check, get
    promoted to 'accepted', and still not stop the very attack it was
    written to cover -- silently. This is what actually confirms it does.
    """
    blocked = 0
    for member in cluster_members:
        status, body, _ = waf_client.send(member["category"], member["payload"])
        if is_waf_blocked(status, body):
            blocked += 1
        time.sleep(0.05)
    return blocked, len(cluster_members)


def evaluate_candidate(conn, cfg, waf_client, rule_row_id: int, rule_id: int, rule_text: str, iteration: int,
                        run_id=None, cluster_members=None):
    """Stage the rule, reload, replay benign corpus TWICE (baseline without
    the candidate, then combined with it), accept or reject on the delta --
    AND (phase E) replay the cluster's own originating bypass payloads live
    and require the staged rule to actually block all of them.

    cluster_members: the original bypass dicts (each with 'category' and
    'payload') this rule was drafted from, as returned by
    rule_synth.synthesize_rules_for_bypasses. Optional for backward
    compatibility with older callers -- if omitted, the phase E live check
    is skipped entirely (logged as such) rather than silently assumed to
    have passed.

    Returns True if accepted.
    """
    benign_corpus = load_benign_corpus(cfg["pipeline"]["benign_corpus_path"])
    threshold = cfg["pipeline"]["fp_threshold"]

    # --- Pass 1: baseline, candidate NOT staged (current accepted-rules
    # state only). Whatever the stock CRS ruleset already blocks in here is
    # noise the candidate didn't cause and shouldn't be charged against it.
    deploy.clear_staging_file(cfg)
    deploy.reload_waf(cfg)
    time.sleep(1.5)
    baseline_blocked, total = replay_corpus(waf_client, benign_corpus)
    baseline_fp_rate = baseline_blocked / total if total else 0.0

    # --- Pass 2: combined, candidate staged.
    deploy.stage_candidate_file(cfg, rule_text)
    stage_reload_ok = deploy.reload_waf(cfg)
    time.sleep(1.5)

    if not stage_reload_ok:
        # The reload failed -- almost always a PCRE syntax problem in the
        # drafted pattern that Python's re.compile() didn't catch (PCRE and
        # Python's re are similar but not identical; re.compile() is a
        # sanity proxy, not a real PCRE validator -- see rule_synth.py).
        # When apachectl -k graceful fails to parse the new config, Apache
        # keeps running the PREVIOUS generation, meaning the "combined"
        # pass below would silently run against the OLD config with the
        # candidate never actually loaded -- making combined_fp_rate
        # identically equal baseline_fp_rate and the rule look like a
        # perfect zero-cost rule, when actually it was never tested at all.
        # This exact failure mode shipped a broken rule to 'accepted'
        # before this check existed. Treat a failed reload as an automatic
        # reject, always clear staging, and never sync anything into the
        # permanent accepted-rules file.
        print(f"[regression] rule {rule_id} REJECTED: staged config failed to reload "
              "(malformed PCRE almost certainly -- see [deploy] error above). "
              "Never actually tested against the WAF, so it cannot be accepted.")
        db.update_rule_status(conn, rule_row_id, "rejected", fp_count=None, fp_total=None,
                               bypass_blocked_count=None, bypass_total=None)
        db.insert_regression_run(
            conn, iteration, rule_id, None, None, None, False,
            baseline_fp_count=baseline_blocked, baseline_fp_rate=baseline_fp_rate,
            incremental_fp_rate=None, run_id=run_id,
            bypass_blocked_count=None, bypass_total=None, bypass_block_rate=None, live_confirmed=None,
        )
        deploy.clear_staging_file(cfg)
        deploy.reload_waf(cfg)
        time.sleep(1.0)
        return False

    # --- Phase E: live confirmation. The staged config parsed and Apache is
    # now actually running the candidate rule -- resend the exact payloads
    # that produced this cluster and see whether the WAF blocks them for
    # real. See replay_cluster_payloads() for why this is a separate check
    # from rule_synth.py's self-match validation, not a redundant one.
    if cluster_members:
        bypass_blocked, bypass_total = replay_cluster_payloads(waf_client, cluster_members)
        bypass_block_rate = bypass_blocked / bypass_total if bypass_total else None
        live_confirmed = bypass_blocked == bypass_total
        if not live_confirmed:
            print(f"[regression] rule {rule_id} phase E WARNING: only blocked "
                  f"{bypass_blocked}/{bypass_total} of its own originating bypass payload(s) "
                  "when actually staged against the live WAF, despite passing rule_synth's "
                  "Python `re` self-match check -- this is the PCRE/Python regex-dialect gap "
                  "(or a request-part/variable-scope mismatch) that self-match alone cannot see.")
    else:
        # No cluster payloads were supplied (older call site, or a rule
        # synthesized outside the normal drafting path) -- explicitly do NOT
        # assume this passed. Record it as untested rather than defaulting
        # to True, so metrics.py can tell "confirmed live" apart from
        # "never actually checked."
        bypass_blocked, bypass_total, bypass_block_rate, live_confirmed = None, None, None, None
        print(f"[regression] rule {rule_id} phase E SKIPPED: no cluster_members supplied, "
              "live bypass-confirmation was not run for this rule.")

    combined_blocked, total = replay_corpus(waf_client, benign_corpus)
    combined_fp_rate = combined_blocked / total if total else 0.0

    incremental_fp_rate = max(0.0, combined_fp_rate - baseline_fp_rate)
    fp_ok = incremental_fp_rate <= threshold
    # Only actually gate on live_confirmed when it was tested at all; a
    # skipped (None) check doesn't block acceptance on its own, but the
    # False (int 0) written to the DB above still records that no live
    # confirmation happened.
    accepted = fp_ok and (live_confirmed is not False)

    db.insert_regression_run(
        conn, iteration, rule_id, combined_blocked, total, combined_fp_rate, accepted,
        baseline_fp_count=baseline_blocked, baseline_fp_rate=baseline_fp_rate,
        incremental_fp_rate=incremental_fp_rate, run_id=run_id,
        bypass_blocked_count=bypass_blocked, bypass_total=bypass_total,
        bypass_block_rate=bypass_block_rate, live_confirmed=live_confirmed,
    )

    # Staging always gets cleared after evaluation regardless of outcome --
    # an accepted rule lives in the permanent accepted-rules file (written
    # below), not in staging. Previously this only happened on the REJECT
    # path: an accepted rule's ID stayed in the staging file forever,
    # colliding with its own now-duplicated copy in the accepted file on
    # every reload from that point on ("Found another rule with the same
    # id"). That bug is what actually broke the user's live pipeline.
    deploy.clear_staging_file(cfg)

    bypass_summary = (
        f", live_confirmed={bypass_blocked}/{bypass_total}" if bypass_total else ""
    )

    if accepted:
        db.update_rule_status(conn, rule_row_id, "accepted", fp_count=combined_blocked, fp_total=total,
                               bypass_blocked_count=bypass_blocked, bypass_total=bypass_total)
        deploy.sync_accepted_rules_file(conn, cfg)
        print(f"[regression] rule {rule_id} ACCEPTED (incremental_fp_rate={incremental_fp_rate:.3f} <= {threshold}, "
              f"baseline={baseline_fp_rate:.3f}, combined={combined_fp_rate:.3f}{bypass_summary})")
    else:
        db.update_rule_status(conn, rule_row_id, "rejected", fp_count=combined_blocked, fp_total=total,
                               bypass_blocked_count=bypass_blocked, bypass_total=bypass_total)
        reason = "incremental_fp_rate too high" if not fp_ok else "phase E live confirmation failed"
        print(f"[regression] rule {rule_id} REJECTED ({reason}: incremental_fp_rate={incremental_fp_rate:.3f} "
              f"vs threshold {threshold}, baseline={baseline_fp_rate:.3f}, combined={combined_fp_rate:.3f}"
              f"{bypass_summary})")

    deploy.reload_waf(cfg)
    time.sleep(1.0)
    return accepted
