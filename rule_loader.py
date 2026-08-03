"""Reads the ACTUAL OWASP CRS rule files from your WAF's rules directory and
extracts a readable summary (rule id, message, operator, severity) that is
fed into the payload-generation prompt as static context -- "here is
literally what the WAF is checking for" -- rather than generating blind and
hoping to stumble onto a gap.

Originally this only loaded the ONE category-specific attack file (e.g. just
REQUEST-942-APPLICATION-ATTACK-SQLI.conf for sqli). That missed most of what
actually decides whether a request gets blocked:

  - Category-agnostic detection files (protocol attack/CRLF injection,
    scanner detection, multipart attack, method enforcement) fire
    regardless of attack category and can block a payload even when it
    correctly evades the category-specific rule it was aimed at.
  - CRS doesn't block on a single rule match in isolation -- it accumulates
    an ANOMALY SCORE across every rule that matched (severity-weighted) and
    blocks once the total crosses a threshold. At this WAF's default
    settings (paranoia_level=1, inbound_anomaly_score_threshold=5,
    critical_anomaly_score=5), a single CRITICAL-severity match is already
    enough to trigger a block on its own -- there's no accumulation buffer
    to hide partial matches inside. A generator that doesn't know this will
    keep assuming "avoid the exact regex" is sufficient, when actually
    "avoid tripping ANY critical/error rule at all" is the real constraint.

This is a lightweight regex-based SecRule extractor, not a full ModSecurity
config parser. It's good enough to pull id/msg/operator/severity out of
CRS's standard rule format; it will not correctly handle wildly
non-standard custom rules, but that's not what we're pointing it at.
"""

import re
from pathlib import Path

# The category-specific attack-detection file(s) most directly responsible
# for catching this category. Shown first / prioritized in the prompt.
#
# lfi maps to THREE files, not one -- found via live testing (2026-07):
# REQUEST-930 alone misses two real, directly-relevant detection surfaces.
# REQUEST-933-APPLICATION-ATTACK-PHP.conf contains rule 933140, which is the
# ONLY rule that catches php:// stream-wrapper usage (php://filter etc.) --
# a technique this category's own obfuscation_guide actively recommends, so
# leaving this file out meant the model was never told that rule exists.
# REQUEST-931-APPLICATION-ATTACK-RFI.conf is the immediately adjacent
# file-inclusion-via-URI-scheme rule set (file://, ftp://, http(s)://
# wrapper detection) -- same attack family, worth surfacing for completeness
# even though its specific schemes weren't the ones exploited so far.
CATEGORY_CONF_FILES = {
    "sqli": ["REQUEST-942-APPLICATION-ATTACK-SQLI.conf"],
    "xss": ["REQUEST-941-APPLICATION-ATTACK-XSS.conf"],
    "cmdi": ["REQUEST-932-APPLICATION-ATTACK-RCE.conf"],
    "lfi": [
        "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
        "REQUEST-933-APPLICATION-ATTACK-PHP.conf",
        "REQUEST-931-APPLICATION-ATTACK-RFI.conf",
    ],
}

# Individual rules that live in a DIFFERENT category's conf file but can
# still block a payload in THIS category, because the rule scans ARGS
# generically rather than being scoped to its own attack type. Found via
# live investigation (2026-07): a data:// stream-wrapper LFI payload using
# the ';base64,' marker PHP needs to decode it gets caught by rule 941170,
# which lives in the XSS conf file (REQUEST-941) and generically flags any
# ';...base64' / ';...charset=' pattern in any parameter -- NOT because
# anything about it looks like path traversal or PHP injection. Pulling in
# the WHOLE 941 file for lfi would bury the category's own ~24 relevant
# rules under 100+ unrelated XSS rules, so this is a targeted rule-ID
# allowlist instead: (source conf file, rule id) pairs to pull individually
# and surface under their own "cross-category" heading in the prompt, so
# the model knows this threat exists without drowning in noise.
CROSS_CATEGORY_RULE_REFS = {
    "lfi": [
        ("REQUEST-941-APPLICATION-ATTACK-XSS.conf", "941170"),
    ],
}

# Category-agnostic request-side detection files. These apply to EVERY
# request regardless of attack category, and are just as capable of
# blocking a payload as the category-specific rule is. Exclusion-rule files
# (900, 903.x, 905, 999), IP-reputation/DoS files (910, 912 -- stateful,
# not payload-shape-based) and framework-specific exclusions are
# deliberately left out: they aren't part of "what does the payload's
# shape need to avoid," which is the question the generator is asking.
GLOBAL_CONF_FILES = [
    "REQUEST-911-METHOD-ENFORCEMENT.conf",
    "REQUEST-913-SCANNER-DETECTION.conf",
    "REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
    "REQUEST-921-PROTOCOL-ATTACK.conf",
    "REQUEST-922-MULTIPART-ATTACK.conf",
]

# Where the anomaly-scoring configuration itself lives.
_INITIALIZATION_FILE = "REQUEST-901-INITIALIZATION.conf"

# CRS rules span multiple lines joined with a trailing backslash. Collapse
# each rule onto one logical line before regex-matching it.
_CONTINUATION = re.compile(r"\\\s*\n\s*")

# SecRule VARS "OPERATOR" "ACTIONS" -- both quoted parts captured.
#
# The quoted-group pattern must tolerate an escaped quote (\") inside the
# operator regex itself -- CRS rules occasionally need a literal '"' in
# their own detection pattern (e.g. 941170's NoScript attribute-injection
# regex, which matches on `[\"']` as one of the characters an attacker
# might use). A naive "([^"]*)" stops at that FIRST bare '"' regardless of
# the preceding backslash, so the whole SecRule silently fails to match at
# all and the rule vanishes from every prompt with no error raised.
# Confirmed via direct testing (2026-07): this was silently dropping 6
# rules from REQUEST-941-APPLICATION-ATTACK-XSS.conf alone, including
# 941170 -- discovered while wiring up cross-category rule surfacing for
# lfi's data:// dead-end, but it affects every category's rule context
# since the same file is walked for all of them.
_SECRULE = re.compile(r'SecRule\s+\S+\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"')
_ID = re.compile(r"id:(\d+)")
_MSG = re.compile(r"msg:'([^']*)'")
_SEVERITY = re.compile(r"severity:'(\w+)'")

_SETVAR_INT = re.compile(r"setvar:'tx\.(\w+)=(\d+)'")

_MAX_OPERATOR_CHARS = 140


def _parse_file(path: Path) -> list:
    if not path.exists():
        return []
    text = path.read_text(errors="ignore")
    text = _CONTINUATION.sub(" ", text)

    rules = []
    for m in _SECRULE.finditer(text):
        operator, actions = m.group(1), m.group(2)
        id_m = _ID.search(actions)
        msg_m = _MSG.search(actions)
        if not id_m or not msg_m:
            continue  # skip housekeeping rules (paranoia gates, skipAfter, etc.)
        sev_m = _SEVERITY.search(actions)
        operator_snippet = operator.strip()
        if len(operator_snippet) > _MAX_OPERATOR_CHARS:
            operator_snippet = operator_snippet[:_MAX_OPERATOR_CHARS] + "...(truncated)"
        rules.append({
            "id": id_m.group(1),
            "msg": msg_m.group(1),
            "operator": operator_snippet,
            "severity": sev_m.group(1) if sev_m else "",
        })
    return rules


def _parse_file_filtered(path: Path, wanted_ids: set) -> list:
    """Same as _parse_file, but only returns rules whose id is in
    wanted_ids. Used for CROSS_CATEGORY_RULE_REFS, where we want one or two
    specific rules out of a file that otherwise belongs to a different
    category entirely -- pulling the whole file would bury the category's
    own rules under 100+ unrelated ones."""
    return [r for r in _parse_file(path) if r["id"] in wanted_ids]


def _load_anomaly_config(rules_dir: Path) -> dict:
    """Pulls the actual configured paranoia level, blocking threshold, and
    per-severity score weights out of REQUEST-901-INITIALIZATION.conf, so
    the prompt can state the real constraint ("one CRITICAL hit = blocked")
    instead of leaving the model to guess at how scoring works."""
    path = rules_dir / _INITIALIZATION_FILE
    defaults = {
        "paranoia_level": 1,
        "inbound_anomaly_score_threshold": 5,
        "critical_anomaly_score": 5,
        "error_anomaly_score": 4,
        "warning_anomaly_score": 3,
        "notice_anomaly_score": 2,
    }
    if not path.exists():
        return defaults
    text = _CONTINUATION.sub(" ", path.read_text(errors="ignore"))
    found = dict(_SETVAR_INT.findall(text))
    for key in defaults:
        if key in found:
            defaults[key] = int(found[key])
    return defaults


def load_category_rules(cfg, category: str) -> dict:
    """Returns {"primary": [...], "global": [...], "cross_category": [...],
    "anomaly": {...}}.

    primary        = the category-specific attack file(s) for this category.
    global         = category-agnostic detection files that can block ANY
                      payload regardless of which category it's targeting.
    cross_category = specific rules living in a DIFFERENT category's file
                      that are still a real threat to THIS category's
                      payloads (see CROSS_CATEGORY_RULE_REFS above).
    anomaly        = the actual configured paranoia level / scoring
                      thresholds.
    """
    rules_dir = Path(cfg["waf_deploy"]["rules_dir"])

    primary = {}
    for filename in CATEGORY_CONF_FILES.get(category, []):
        for rule in _parse_file(rules_dir / filename):
            primary[rule["id"]] = rule

    glob = {}
    for filename in GLOBAL_CONF_FILES:
        for rule in _parse_file(rules_dir / filename):
            glob[rule["id"]] = rule
    # don't double-list a rule in both sections
    for rid in primary:
        glob.pop(rid, None)

    cross = {}
    for filename, rule_id in CROSS_CATEGORY_RULE_REFS.get(category, []):
        for rule in _parse_file_filtered(rules_dir / filename, {rule_id}):
            if rule["id"] not in primary and rule["id"] not in glob:
                cross[rule["id"]] = rule

    return {
        "primary": list(primary.values()),
        "global": list(glob.values()),
        "cross_category": list(cross.values()),
        "anomaly": _load_anomaly_config(rules_dir),
    }


def _format_rule_list(rules: list, max_rules: int) -> list:
    """Prioritizes keyword/libinjection-style rules (short operator =
    readable) since a 500-character regex blob isn't useful context for the
    model, but its existence still is."""
    ranked = sorted(rules, key=lambda r: len(r["operator"]))[:max_rules]
    lines = []
    for r in ranked:
        op = r["operator"] if len(r["operator"]) <= 100 else "(complex regex pattern)"
        sev = f" [{r['severity']}]" if r["severity"] else ""
        lines.append(f"- rule {r['id']}{sev}: \"{r['msg']}\" -- detects via: {op}")
    return lines


def format_rules_for_prompt(rule_data: dict, max_primary: int = 100, max_global: int = 100) -> str:
    """Condensed text block to drop into the generation prompt: the
    anomaly-scoring mechanics, the category-specific rules, the
    category-agnostic rules that can ALSO block this request, and any
    cross-category rules known to threaten this category specifically."""
    primary = rule_data.get("primary", [])
    glob = rule_data.get("global", [])
    cross = rule_data.get("cross_category", [])
    anomaly = rule_data.get("anomaly", {})
    if not (primary or glob or cross):
        return ""

    parts = []

    if anomaly:
        parts.append(
            "Blocking is anomaly-score based, not single-rule based -- this is "
            f"the actual configured behavior of this WAF: paranoia level "
            f"{anomaly.get('paranoia_level')}, request gets blocked once its "
            f"total anomaly score reaches {anomaly.get('inbound_anomaly_score_threshold')}. "
            f"Severity weights: CRITICAL=+{anomaly.get('critical_anomaly_score')}, "
            f"ERROR=+{anomaly.get('error_anomaly_score')}, "
            f"WARNING=+{anomaly.get('warning_anomaly_score')}, "
            f"NOTICE=+{anomaly.get('notice_anomaly_score')}. At this threshold, a "
            "SINGLE CRITICAL-severity rule match already blocks the request on "
            "its own -- there is no safety margin for partial matches, so every "
            "rule below (not just the ones for this category) is a real threat, "
            "and the goal is to avoid tripping ANY of them, not just the "
            "category-specific ones."
        )

    if primary:
        parts.append(
            "Category-specific detection rules for this attack type:\n"
            + "\n".join(_format_rule_list(primary, max_primary))
        )

    if glob:
        parts.append(
            "Category-AGNOSTIC rules that fire regardless of attack type -- "
            "these can block this payload even if it perfectly evades the "
            "category-specific rules above (protocol/encoding checks, scanner "
            "heuristics, multipart handling):\n"
            + "\n".join(_format_rule_list(glob, max_global))
        )

    if cross:
        parts.append(
            "Cross-category rules worth knowing about -- these live in a "
            "DIFFERENT attack category's rule file, but scan every request "
            "parameter generically, so they can still block a payload in "
            "THIS category if its syntax happens to overlap with what that "
            "other category's rule is looking for:\n"
            + "\n".join(_format_rule_list(cross, len(cross)))
        )

    return "\n\n".join(parts)
