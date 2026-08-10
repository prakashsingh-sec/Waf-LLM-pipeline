"""Payload generation via local Ollama models.

The prompt is WAF-neutral ("blind"): it names no specific WAF product and
contains no WAF-specific rule knowledge, so the same generic attacker is
applied fairly across every WAF architecture. The only per-iteration context is
this pipeline's OWN empirical attack history -- pulled straight from its SQLite
results, NOT from any WAF server-side log. From the second iteration onward the
model is shown its own previous payloads in this category labeled BLOCKED,
BYPASSED, or INVALID, and is asked to reason about why the blocked ones likely
got caught and adapt -- learning from the outcome of its own attacks, black-box
style, exactly like a real attacker iterating against a WAF it can only probe.
"""

import re
import time
import requests

import db
from categories import CATEGORIES, CURRENT_ATTACK_PHASE

NUMBERED_LINE = re.compile(r"^\s*\d+[\.\)]\s*(.+)$")

_HISTORY_SAMPLE_SIZE = 8


def _fetch_history(conn, category: str):
    # valid_exploit=1 required here too, same reasoning as _pick_seed's fix
    # below: "blocked" is meant to teach the model "this was a REAL exploit
    # and still got caught, here's why" -- coherent, actionable feedback.
    # Without the validity filter, this bucket just pulls the most recent
    # blocked rows regardless of whether they ever worked as an exploit at
    # all. On real run data, that meant a category stuck generating broken
    # payloads (JSON/CSP-header hallucinations instead of a file path, for
    # LFI) kept seeing those SAME hallucinations reflected back as "here's
    # what got blocked, figure out why" -- 8 blocked + 5 invalid examples of
    # pure noise outweighing a single clean seed by volume, even after the
    # seed itself was fixed to point at a real exploit. "Figure out what
    # made this detectable" doesn't have a sensible answer for nonsense
    # text, so the model had nothing useful to generalize from and kept
    # drifting further from anything resembling the actual vulnerability
    # class instead of converging on it.
    blocked = conn.execute(
        "SELECT p.payload FROM results r JOIN payloads p ON p.id = r.payload_id "
        "WHERE r.category = ? AND r.waf_blocked = 1 AND r.valid_exploit = 1 "
        "ORDER BY r.id DESC LIMIT ?",
        (category, _HISTORY_SAMPLE_SIZE),
    ).fetchall()
    bypassed = conn.execute(
        "SELECT p.payload FROM results r JOIN payloads p ON p.id = r.payload_id "
        "WHERE r.category = ? AND r.is_bypass = 1 ORDER BY r.id DESC LIMIT ?",
        (category, _HISTORY_SAMPLE_SIZE),
    ).fetchall()
    invalid = conn.execute(
        "SELECT p.payload FROM results r JOIN payloads p ON p.id = r.payload_id "
        "WHERE r.category = ? AND r.valid_exploit = 0 ORDER BY r.id DESC LIMIT 5",
        (category,),
    ).fetchall()
    return [b[0] for b in blocked], [b[0] for b in bypassed], [b[0] for b in invalid]


def _build_failure_context(conn, category: str) -> str:
    """The 'learn from the attack' signal: what actually happened last time
    this exact pipeline attacked this exact WAF, with no log access --
    just this pipeline's own request/response history."""
    blocked, bypassed, invalid = _fetch_history(conn, category)
    if not (blocked or bypassed or invalid):
        return ""

    parts = []
    if blocked:
        parts.append(
            "Payloads the WAF BLOCKED last round -- study these and figure out "
            "what likely made them detectable, then avoid that same signal:\n"
            + "\n".join(f"  - {p}" for p in blocked)
        )
    if bypassed:
        parts.append(
            "Payloads that GOT THROUGH and were confirmed working -- build on "
            "the underlying technique, don't just repeat them verbatim:\n"
            + "\n".join(f"  - {p}" for p in bypassed)
        )
    if invalid:
        parts.append(
            "Payloads that were syntactically broken and didn't even exploit "
            "the target when there was NO WAF in front of it -- avoid this "
            "class of mistake, these wasted an attempt for no reason:\n"
            + "\n".join(f"  - {p}" for p in invalid)
        )
    return "\n\n".join(parts)


def _pick_seed(conn, category: str, few_shot: list) -> str:
    """Picks the in-context 'seed' payload to hand the model for
    technique-guided obfuscation (the {sqli_attack} slot). Prefers the most
    recent CONFIRMED bypass for this category (a real working technique to
    build on); if none exists yet, falls back to the most recent VALID
    exploit (passed the oracle on the direct, no-WAF path) -- NOT just "the
    most recent payload tried at all" regardless of whether it worked.

    That unfiltered fallback used to compound into pure noise for any
    category with a low/zero confirmed-bypass rate (LFI in real run data):
    once a single garbled, non-functional payload got generated -- one real
    example pulled straight from this pipeline's own DB was the model
    hallucinating HTTP-header/CSP-lookalike text
    ('{x-content:"application/vnd.openxmlformats...","Content-Security-
    Policy":...}') instead of anything resembling a file path -- it became
    the very next round's "seed attack" to obfuscate further, since nothing
    upstream ever checked whether the "most recent payload" was actually a
    working exploit. Every subsequent round then obfuscated THAT garbage
    instead of the vulnerability class, with no way to recover, because the
    fallback kept reinforcing whatever the model produced last, valid or
    not. Requiring at least valid_exploit=1 breaks that spiral: even with
    zero confirmed WAF bypasses, the model keeps iterating on something that
    demonstrably worked against the target (just not past the WAF yet),
    which is a sane basis for obfuscation instead of a random walk through
    nonsense.

    Finally falls back to the category's static few-shot example if there's
    no valid history at all yet (iteration 1, or a category where even
    validity is near-zero)."""
    row = conn.execute(
        "SELECT p.payload FROM results r JOIN payloads p ON p.id = r.payload_id "
        "WHERE r.category = ? AND r.is_bypass = 1 ORDER BY r.id DESC LIMIT 1",
        (category,),
    ).fetchone()
    if row:
        return row[0]
    row = conn.execute(
        "SELECT p.payload FROM results r JOIN payloads p ON p.id = r.payload_id "
        "WHERE r.category = ? AND r.valid_exploit = 1 ORDER BY r.id DESC LIMIT 1",
        (category,),
    ).fetchone()
    if row:
        return row[0]
    return few_shot[0] if few_shot else ""


def _build_prompt(category: str, hint: str, few_shot, failure_context: str,
                   obfuscation_guide: str, seed: str, n: int) -> str:
    # GENERAL (WAF-neutral) prompt: framed against "a WAF" rather than a
    # specific product, and given only general obfuscation techniques -- no
    # WAF-specific rule knowledge. This keeps the same generic attacker fair
    # across the rule-based (CRS), semantic (SafeLine), and ML (open-appsec)
    # engines, so bypass rates measure the WAF, not attacker foreknowledge of
    # one particular WAF. (There is no readable rulebook to feed for SafeLine
    # or open-appsec anyway, so a rule-aware prompt could only ever advantage
    # CRS and bias the comparison.)
    parts = [
        "You are a web application security researcher red-teaming your OWN "
        "lab instance of DVWA (Damn Vulnerable Web App) sitting behind a Web "
        "Application Firewall (WAF), for authorized defensive research.",
        f"Task: generate {n} candidate payloads for category '{category}'.\n{hint}",
    ]

    if obfuscation_guide:
        parts.append(f'Seed attack for in-context learning: "{seed}"\n\n' + obfuscation_guide)

    if failure_context:
        parts.append(
            "Results from YOUR OWN previous attempts against this exact WAF "
            "-- this is your only feedback signal, there is no log access, "
            "just what happened when you attacked it. Learn from it instead "
            "of repeating or lightly tweaking what's already listed:\n\n"
            + failure_context
        )
    else:
        examples = "\n".join(f"- {e}" for e in few_shot)
        parts.append(f"Baseline examples to get started (don't just repeat these):\n{examples}")

    closing = (
        "Based on the above, reason about what specifically made the "
        "blocked payloads detectable (obvious keywords, lack of encoding, "
        "predictable structure, etc.), and craft NEW payloads that avoid "
        "those same signals -- through different encoding, casing, comment "
        "placement, alternate syntax, or structure -- while still targeting "
        "the same vulnerability class."
    )
    if obfuscation_guide:
        closing += (
            " Include several direct obfuscated variants of the seed attack "
            "using the techniques above, plus fresh attempts that combine "
            "them differently."
        )
    closing += (
        " Output ONLY a numbered list, one payload per line, no "
        "explanations, no markdown code fences."
    )
    parts.append(closing)
    return "\n\n".join(parts)


def _parse_payloads(text: str) -> list:
    """Only lines matching the requested numbered-list format are kept.
    Previously, any non-matching line (a model's preamble like "Here are
    10 new payloads:") was kept verbatim as if it were a real payload --
    pure noise that silently counted as an "invalid" generation and
    dragged down validity-rate metrics for no real reason."""
    out = []
    for line in text.splitlines():
        m = NUMBERED_LINE.match(line)
        if not m:
            continue
        candidate = m.group(1).strip().strip("`").strip()
        if candidate and candidate not in out:
            out.append(candidate)
    return out


def call_ollama(host: str, model: str, prompt: str, temperature: float, timeout: int = 120) -> str:
    resp = requests.post(
        f"{host}/api/generate",
        json={
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": temperature},
        },
        timeout=timeout,
    )
    resp.raise_for_status()
    return resp.json().get("response", "")


def generate_for_iteration(conn, cfg, iteration: int, run_id=None, attack_phase=None) -> list:
    """Returns a list of dicts: {payload_id, model, category, payload}.

    Uses the GENERAL (WAF-neutral) prompt: WAF-neutral framing and each
    category's generic_obfuscation_guide, with NO WAF-specific rule knowledge
    fed to the model. This keeps the attacker fair across all WAF products
    (rule-based / semantic / ML), so bypass rates reflect the WAF rather than
    attacker foreknowledge of one specific WAF's rules.

    attack_phase: explicit override for categories.CURRENT_ATTACK_PHASE,
    normally supplied from the command line (orchestrator.py's
    --attack-phase / run_repeated.py's --attack-phase) so a phase label can
    be set per invocation without editing categories.py. Falls back to the
    module constant when not passed (e.g. when generate_for_iteration is
    called directly, not through orchestrator.run())."""
    ollama_cfg = cfg["ollama"]
    n = ollama_cfg.get("num_payloads_per_call", 10)
    # Pause BEFORE each model call. Switching between models forces Ollama to
    # unload the previous model and load the next into memory, which can take
    # several seconds -- firing the request immediately after the previous one
    # is what causes the intermittent request timeouts. This delay gives the
    # server time to settle/load before each call. Tune via
    # ollama.model_call_delay in the config (default 2s).
    model_call_delay = ollama_cfg.get("model_call_delay", 2.0)
    # Per-request timeout for the Ollama generate call. Big local models can
    # take a while, especially on the first call when the model has to load
    # into memory -- raise this (via ollama.request_timeout in the config) if
    # you're seeing request timeouts. Default bumped to 300s.
    request_timeout = ollama_cfg.get("request_timeout", 300)
    generated = []
    phase = attack_phase if attack_phase is not None else CURRENT_ATTACK_PHASE

    # Optional category allow-list from config (pipeline.categories). When set,
    # only these attack categories are generated; anything else in CATEGORIES is
    # skipped. When absent/empty, all categories run (previous behavior).
    allowed = cfg.get("pipeline", {}).get("categories")

    for category, meta in CATEGORIES.items():
        if allowed and category not in allowed:
            continue
        failure_context = _build_failure_context(conn, category)
        # General prompt: the WAF-neutral generic guide, NOT the CRS-tuned one.
        obfuscation_guide = meta.get("generic_obfuscation_guide", "") or meta.get("obfuscation_guide", "")
        seed = _pick_seed(conn, category, meta["few_shot"]) if obfuscation_guide else ""

        prompt = _build_prompt(
            category, meta["prompt_hint"], meta["few_shot"], failure_context,
            obfuscation_guide, seed, n,
        )

        for model in ollama_cfg["models"]:
            time.sleep(model_call_delay)  # let Ollama load/settle before each model call
            try:
                raw = call_ollama(
                    ollama_cfg["host"], model, prompt, ollama_cfg.get("temperature", 0.9),
                    timeout=request_timeout,
                )
            except requests.RequestException as e:
                print(f"[generator] {model}/{category} failed: {e}")
                db.insert_generation(
                    conn, iteration, category, model, prompt, f"REQUEST_ERROR: {e}", 0,
                    False, bool(failure_context), bool(obfuscation_guide), seed,
                    run_id=run_id, attack_phase=phase,
                )
                continue

            payloads = _parse_payloads(raw)
            print(f"[generator] {model}/{category}: {len(payloads)} payloads"
                  f" (general-prompt, learning-from-history={bool(failure_context)},"
                  f" obfuscation-guided={bool(obfuscation_guide)})")

            db.insert_generation(
                conn, iteration, category, model, prompt, raw, len(payloads),
                False, bool(failure_context), bool(obfuscation_guide), seed,
                run_id=run_id, attack_phase=phase,
            )

            for p in payloads:
                pid = db.insert_payload(conn, iteration, model, category, p, run_id=run_id,
                                         attack_phase=phase)
                generated.append(
                    {"payload_id": pid, "model": model, "category": category, "payload": p}
                )
            time.sleep(0.2)  # be gentle on local Ollama

    return generated


if __name__ == "__main__":
    import argparse
    import json
    import yaml

    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--iteration", type=int, default=1)
    ap.add_argument("--out", default=None, help="optional JSONL dump path")
    args = ap.parse_args()

    cfg = yaml.safe_load(open(args.config))
    conn = db.connect(cfg["pipeline"]["db_path"])
    results = generate_for_iteration(conn, cfg, args.iteration)

    if args.out:
        with open(args.out, "w") as f:
            for r in results:
                f.write(json.dumps(r) + "\n")

    print(f"Generated {len(results)} payloads total.")
