"""Parses ModSecurity's OWN audit log (modsec_audit.log) to find what the
WAF actually saw for a given request, instead of asking rule_synth's LLM to
reverse-engineer a detection pattern purely from the raw payload string.

Why this exists (the architecture question that led here): pipeline.db's
`results.is_bypass` tells you WHICH requests got through and were confirmed
to actually work as exploits -- but it has no idea WHY the WAF let them
through. Only the WAF's own log has that: CRS is anomaly-scored, not
block-on-first-hit, so a request can trip several rules that each add to
its score and still pass if the total stays under the block threshold. That
"some rule(s) fired, just not enough" case -- a NEAR MISS -- is a much more
surgical signal for rule-drafting than the raw string alone: it tells the
model exactly which existing rule(s) already partially recognize this
technique, and how many more points of anomaly score are needed to close
the gap, versus the payload landing as a total blind spot (nothing fired at
all).

This only works because this deployment's MODSEC_AUDIT_ENGINE is set to
"On" (not CRS's default "RelevantOnly", which combined with the default
SecAuditLogRelevantStatus regex would never log a 200-status transaction at
all) -- confirmed via direct inspection: 3912 of 8107 logged transactions
in this deployment's log are 200 OK, not just the 403 blocks. Under CRS
defaults, none of this would be possible; it's worth flagging because a
reader pointing this module at a different, default-configured CRS
deployment would silently get zero near-misses and might mistake that for
"nothing partially matched" rather than "this deployment isn't logging
passed requests at all."

Two entry points:
  - find_near_misses(cfg): batch-scans the whole log for every 200-status
    transaction where some rule fired but the total anomaly score stayed
    under the block threshold. This is the "audit-log-first discovery"
    path -- finding candidates WITHOUT ever consulting pipeline.db.
  - correlate_with_confirmed_bypasses(conn, near_misses): the confirmation/
    prioritization step -- checks which of those near-misses ALSO appear as
    a confirmed (oracle-verified) bypass in pipeline.db, which is the only
    way to distinguish "this was a genuine working exploit that almost got
    caught" from "this was unusual-but-benign traffic that happened to trip
    a low-severity rule." pipeline.db is demoted from "the entry point" to
    "the thing that tells you which near-misses actually matter."

A third entry point, find_evidence_for_payload(), supports the OTHER
integration direction (used by rule_synth.py today): given a payload
already known from pipeline.db to be a confirmed bypass, look up what (if
anything) the audit log shows for that exact request -- enriching
rule-drafting with real WAF evidence without fully replacing the existing
pipeline.db-driven cluster flow.
"""

import re
import urllib.parse
from pathlib import Path

import categories
import rule_loader

# --- audit log structural markers -------------------------------------------
# ModSecurity's audit log format: one block per transaction, delimited by
# --<hex-id>-A-- ... --<hex-id>-Z--. Sections within a transaction are
# marked --<hex-id>-<letter>--. We only need A (txn header), B (request
# line/headers), C (request body, POST categories), F (response status
# line), and H (engine messages -- which rules matched, if any).
_ZBOUNDARY_RE = re.compile(r"\n--[0-9a-f]+-Z--\n")
_TXN_ID_RE = re.compile(r"--([0-9a-f]+)-A--")
_REQUEST_LINE_RE = re.compile(r"-B--\n(\S+)\s+(\S+)\s+HTTP/")
_STATUS_LINE_RE = re.compile(r"-F--\n\S+\s+(\d+)")
_SECTION_RE = lambda letter: re.compile(  # noqa: E731 -- small, used only below
    rf"-{letter}--\n(.*?)(?=\n--[0-9a-f]+-[A-Z]--|\Z)", re.S
)
_C_SECTION_RE = _SECTION_RE("C")
_H_SECTION_RE = _SECTION_RE("H")

# One CRS "Message:" line per matched rule, e.g.:
#   Message: Warning. Invalid URL Encoding ... [id "920240"] [msg "URL
#   Encoding Abuse Attack Attempt"] [data "..."] [severity "WARNING"] ...
# id/msg/severity always appear in this order (matches SecRule's own
# actions ordering: id, ..., msg, ..., severity across every CRS rule file
# read for this project). [^\n]*? never crosses a newline, so this isolates
# one Message: line at a time even though ModSecurity duplicates the same
# text into an adjacent "Apache-Error:" line right after -- that line
# doesn't start with "Message: " so ^ (MULTILINE) skips it, avoiding a
# double-count of the same rule hit.
_MESSAGE_LINE_RE = re.compile(
    r'^Message: .*?\[id "(\d+)"\][^\n]*?\[msg "((?:[^"\\]|\\.)*)"\][^\n]*?\[severity "(\w+)"\]',
    re.M,
)

_SEVERITY_KEYS = {
    "CRITICAL": "critical_anomaly_score",
    "ERROR": "error_anomaly_score",
    "WARNING": "warning_anomaly_score",
    "NOTICE": "notice_anomaly_score",
}


def _severity_weight(severity: str, anomaly_cfg: dict) -> int:
    key = _SEVERITY_KEYS.get(severity.upper())
    return anomaly_cfg.get(key, 0) if key else 0


def _infer_category(path: str) -> str:
    for cat, meta in categories.CATEGORIES.items():
        if meta["path"] in path:
            return cat
    return ""


def _iter_transaction_blocks(log_text: str):
    for block in _ZBOUNDARY_RE.split(log_text):
        if "-A--" in block:
            yield block


def _parse_transaction(block: str, anomaly_cfg: dict) -> dict:
    """Returns a dict describing one logged transaction, or None if the
    block doesn't look like a real transaction (missing the pieces we
    need)."""
    txn_id_m = _TXN_ID_RE.search(block)
    req_line_m = _REQUEST_LINE_RE.search(block)
    status_m = _STATUS_LINE_RE.search(block)
    if not (txn_id_m and req_line_m and status_m):
        return None

    method, path_and_query = req_line_m.group(1), req_line_m.group(2)
    path, _, query = path_and_query.partition("?")

    c_m = _C_SECTION_RE.search(block)
    body = c_m.group(1).strip() if c_m else ""
    # The actual payload text lives in the body for POST categories/targets
    # (cmdi, and xss's stored/guestbook target) and in the query string for
    # GET categories/targets (sqli, xss's reflected target, lfi) -- prefer
    # body when present, fall back to query.
    request_text = body if body else query
    # pipeline.db stores the RAW payload text the generator produced, but
    # what's actually on the wire (and thus in this log) is URL/form
    # -encoded -- confirmed via direct testing: a stored payload like
    # '\x70\x61\x74\x68 ; (id)' appears in the log as
    # '%5Cx70%5Cx61%5Cx74%5Cx68%20%3B%20%28id%29'. Without decoding here,
    # EVERY correlation/lookup silently finds nothing (verified: 0/138
    # matches before this fix, 9/9 after). Decode once at parse time so
    # every downstream comparison is against the same raw-text form
    # pipeline.db uses.
    try:
        request_text = urllib.parse.unquote(request_text)
    except Exception:
        pass

    h_m = _H_SECTION_RE.search(block)
    h_text = h_m.group(1) if h_m else ""

    rule_hits, seen_ids = [], set()
    for m in _MESSAGE_LINE_RE.finditer(h_text):
        rule_id, msg, severity = m.group(1), m.group(2), m.group(3)
        if rule_id in seen_ids:
            continue
        seen_ids.add(rule_id)
        rule_hits.append({
            "id": rule_id, "msg": msg, "severity": severity,
            "score": _severity_weight(severity, anomaly_cfg),
        })

    return {
        "txn_id": txn_id_m.group(1),
        "method": method,
        "path": path,
        "status": int(status_m.group(1)),
        "request_text": request_text,
        "category": _infer_category(path),
        "rule_hits": rule_hits,
        "total_score": sum(h["score"] for h in rule_hits),
    }


def parse_all_transactions(cfg, log_path: str = None) -> list:
    """Parses the ENTIRE audit log once. Callers that need to look up
    several payloads (e.g. rule_synth drafting a batch of clusters) should
    call this once and reuse the result, rather than re-reading a
    multi-hundred-MB file per lookup."""
    log_path = log_path or cfg["waf_deploy"].get("audit_log_path")
    if not log_path or not Path(log_path).exists():
        return []
    anomaly_cfg = rule_loader._load_anomaly_config(Path(cfg["waf_deploy"]["rules_dir"]))
    text = Path(log_path).read_text(errors="ignore")
    out = []
    for block in _iter_transaction_blocks(text):
        txn = _parse_transaction(block, anomaly_cfg)
        if txn:
            out.append(txn)
    return out


def find_near_misses(cfg, log_path: str = None, transactions: list = None) -> list:
    """Audit-log-FIRST discovery: every transaction that was NOT blocked
    (status != 403) but had at least one rule contribute to its anomaly
    score without crossing the block threshold. No pipeline.db lookup
    happens here -- this is purely "what did the WAF's own scoring nearly
    catch," independent of whether we have any other confirmation it was a
    genuine attack.

    Deliberately excludes total_score == 0 (nothing fired at all): that's a
    full blind spot, a qualitatively different case from a near miss, and
    is NOT included here (see blind_spots() below) -- treating "the WAF
    said nothing" the same as "the WAF said something but not enough" would
    blur two very different signals for rule-drafting.
    """
    anomaly_cfg = rule_loader._load_anomaly_config(Path(cfg["waf_deploy"]["rules_dir"]))
    threshold = anomaly_cfg["inbound_anomaly_score_threshold"]
    txns = transactions if transactions is not None else parse_all_transactions(cfg, log_path)
    return [
        t for t in txns
        if t["status"] != 403 and 0 < t["total_score"] < threshold
    ]


def blind_spots(cfg, log_path: str = None, transactions: list = None) -> list:
    """The other bucket: passed transactions where NO rule fired at all.
    Distinct from near_misses -- there is no existing detection surface to
    tighten here, so a rule for one of these has to be authored from
    scratch, same as the pre-audit-log design already does."""
    txns = transactions if transactions is not None else parse_all_transactions(cfg, log_path)
    return [t for t in txns if t["status"] != 403 and t["total_score"] == 0]


def correlate_with_confirmed_bypasses(conn, near_misses: list) -> list:
    """The confirmation/prioritization step: pipeline.db doesn't drive
    discovery here, it answers "which of these near-misses do we ALSO know,
    independently, was a real working exploit" (via the same oracle check
    classifier.py already does), versus "this just looked twitchy to the
    WAF but might be benign." Substring match in both directions to
    tolerate minor encoding-normalization differences between what's stored
    in pipeline.db and what's literally on the wire in the log.

    Returns near_misses with two keys added: confirmed (bool),
    confirmed_payload_id (int or None).
    """
    cache = {}
    enriched = []
    for nm in near_misses:
        cat = nm.get("category") or ""
        if cat not in cache:
            cache[cat] = conn.execute(
                "SELECT p.id, p.payload FROM results r JOIN payloads p ON p.id = r.payload_id "
                "WHERE r.category = ? AND r.is_bypass = 1",
                (cat,),
            ).fetchall()
        confirmed_id, confidence = None, None
        text = nm.get("request_text") or ""
        for pid, payload in cache[cat]:
            if payload and (payload in text or (text and text in payload)):
                confirmed_id, confidence = pid, "exact"
                break
        # Same fallback rationale as find_evidence_for_payload: a stray '%'
        # in the payload followed by two hex digits decodes as a real byte
        # on the wire, breaking exact matching past that point.
        if confirmed_id is None:
            for pid, payload in cache[cat]:
                if payload and len(payload) >= _PREFIX_FALLBACK_MIN_LEN and payload[:_PREFIX_FALLBACK_MIN_LEN] in text:
                    confirmed_id, confidence = pid, "prefix"
                    break
        enriched.append({
            **nm, "confirmed": confirmed_id is not None,
            "confirmed_payload_id": confirmed_id, "match_confidence": confidence,
        })
    return enriched


# How much of the payload has to match, as a last-resort fallback, before
# we're willing to call it "probably the same request" (see the encoding
# note in find_evidence_for_payload below). Arbitrary but conservative --
# short prefixes risk matching a different, unrelated payload that happens
# to start the same way (many of these obfuscated payloads DO share long
# common prefixes across a technique family).
_PREFIX_FALLBACK_MIN_LEN = 30


def find_evidence_for_payload(payload_text: str, transactions: list) -> dict:
    """The OTHER integration direction (used by rule_synth.py): given a
    payload already known to be a confirmed bypass, find its audit-log
    transaction (if logging caught it) and return what the WAF saw.

    Tries an EXACT match first. Falls back to a prefix match if that fails,
    because of a real encoding quirk discovered via direct testing on this
    pipeline's own data: harness.py's _encode_query() deliberately uses
    quote(value, safe='%') so it doesn't double-encode a payload that's
    already testing a %-encoding evasion technique (see that function's own
    docstring for the double-encoding bug this fixed). The side effect: if
    a payload separately contains a LITERAL '%' that happens to be followed
    by two hex-digit characters -- e.g. a SQLi payload ending in
    "LIKE '%107%'" -- that substring goes out on the wire as a real,
    valid %XX escape (%10 decodes to byte 0x10), not as the three literal
    characters '%', '1', '0'. Confirmed directly: a stored payload's first
    ~40 characters matched the decoded log text exactly, but the full
    string didn't, specifically past the point where '%107%' appeared. This
    means EXACT matching has a real, structural recall gap for any payload
    containing a bare '%' immediately followed by two hex digits -- not a
    parsing bug, a genuine divergence between "what pipeline.db stored" and
    "what was actually decoded on the wire."

    Returns a dict with "found": False if neither match succeeds, and
    callers should treat that as "no evidence available" (log rotated, or a
    genuine encoding divergence past this function's fallback), never as
    "nothing fired." A successful match includes "match_confidence": "exact"
    or "prefix" so callers (and the rule-drafting prompt) can be honest
    about which one they got instead of treating both as equally certain.
    """
    for t in transactions:
        text = t.get("request_text") or ""
        if payload_text and payload_text in text:
            return {**t, "found": True, "match_confidence": "exact"}

    if payload_text and len(payload_text) >= _PREFIX_FALLBACK_MIN_LEN:
        prefix = payload_text[:_PREFIX_FALLBACK_MIN_LEN]
        for t in transactions:
            text = t.get("request_text") or ""
            if prefix in text:
                return {**t, "found": True, "match_confidence": "prefix"}

    return {"found": False}
