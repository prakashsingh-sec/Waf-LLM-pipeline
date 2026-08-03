"""Drafts a ModSecurity SecRule for a CLUSTER of confirmed bypasses that share
the same underlying evasion technique -- not one rule per individual payload.

Why clustered instead of per-payload (this replaced the original per-payload
design after real run data showed it failing): asking a small local LLM to
hand-escape one specific, often heavily-obfuscated payload's literal text
into a working regex is a mechanical character-by-character task that these
models are unreliable at, and it gets WORSE exactly as payloads get more
complex -- which is what better obfuscation prompting is supposed to
produce. On real pipeline output, a single nested CONCAT/ORD/HEX/NULLIF SQLi
payload exhausted all 3 configured models (6 total attempts) without ever
producing a pattern that both compiled AND actually matched the source
payload; the confirmed bypass was thrown away with zero rule coverage.

The fix: instead of "transcribe and escape this exact string," ask the model
to write a rule from SEVERAL example payloads that share a technique
signature (detected via simple keyword/function-name tagging per category --
see _signature()), framed as "detect the structural pattern common to this
whole family," the way a human WAF rule author would look at a batch of
similar bypasses and generalize, rather than pattern-match one. This also
means a single rule can cover multiple confirmed bypasses at once. A cluster
of size 1 still goes through the same path -- it just degrades to "match
this one example," same as before, but with technique-tag context in the
prompt that a bare single-payload prompt didn't have.

The LLM output is still NEVER trusted blindly:
  - it must compile as a valid Python `re` pattern (proxy check for PCRE
    sanity)
  - it must self-match EVERY payload in the cluster it was drafted from --
    not just one -- before being accepted
  - the wrapped rule is only ever written in 'candidate' status; regression.py
    decides whether it gets promoted to 'accepted' and stays deployed
  - (phase E) even after self-match passes here, regression.py stages the
    rule against the REAL WAF and requires it to actually block every
    payload in the cluster live -- Python's `re` self-matching a string is
    not proof that ModSecurity's PCRE engine blocks the equivalent live HTTP
    request; see CURRENT_RULE_SYNTH_PHASE's "E" note above

If every model exhausts its drafting attempts for a cluster, that cluster is
simply skipped (logged, not deployed) -- there is deliberately no
auto-escaped literal-string fallback here. A generalized, technique-level
rule is the whole point of this design; silently falling back to a narrow
per-payload literal match would defeat it and hide how often genuine
generalization is actually succeeding.

Custom rule IDs are taken from a reserved local range (config: waf_deploy.
custom_id_start) so they can never collide with CRS's own rule IDs.
"""

import json
import re
from pathlib import Path

import requests

import audit_log_parser
import db
import rule_loader

# Tracks which rule_synth APPROACH produced a given rules/rule_drafts row,
# for metrics.py's ablation comparison across the project's history:
#   A = original single-model drafting (pre-dates this codebase's current
#       form; see merge_old_pipeline.py for how historical rows got labeled)
#   B = single-model + explicit escaping-rules prompt fix
#   C = multi-model drafting (try every configured model, not just one) --
#       this was "current" until the change below
#   D = CLUSTER-based drafting: group confirmed bypasses by technique
#       signature and draft one rule from several example payloads at once,
#       validated against ALL of them, instead of hand-escaping one
#       payload's literal text. NOTE: despite the letter sequence reading
#       like a progression of the same idea, D is NOT model fine-tuning (no
#       model weights are trained/adjusted anywhere in this pipeline) --
#       it's a prompting/architecture change, same as B and C were.
#   E = same clustered drafting as D, PLUS a live confirmation gate added to
#       regression.py: with the candidate staged and Apache successfully
#       reloaded, the exact payload(s) that produced this rule get resent
#       through the REAL WAF, and acceptance now also requires every one of
#       them to actually get blocked -- not just pass the self-match check
#       below. That self-match check only proves the drafted pattern
#       matches its source text under PYTHON's `re` engine; it says nothing
#       about whether ModSecurity's PCRE engine, applied to a real HTTP
#       request parsed into ARGS/REQUEST_BODY/REQUEST_HEADERS, will flag the
#       same string. A pattern can satisfy self-match and still fail live
#       (PCRE/Python regex-dialect divergence, an unsupported construct, or
#       the payload landing outside the rule's targeted variables) -- phase
#       E exists to catch that gap instead of silently accepting a rule that
#       never actually stops the attack it was written for. See
#       regression.py's replay_cluster_payloads().
#   F = added after real run data showed phase E's LLM-only drafting was
#       failing almost every cluster it touched -- across the DB, sqli sat
#       at 7/605 (1.2%) drafts succeeding and cmdi at 3/111 (2.7%), with two
#       dominant, very different failure modes: (1) small local models
#       (mistral:7b, dolphin-mistral:7b especially) routinely ignored
#       "output ONLY the pattern" and returned a plain-English description
#       of the rule instead of the rule itself -- e.g. "This pattern should
#       match all provided examples..." -- which still "compiles" as a
#       harmless literal-text regex, so it silently burned an attempt
#       instead of failing fast with a targeted correction; and (2) even
#       when a model DID emit real regex syntax, it overwhelmingly
#       transcribed the noisy hex/percent-encoded PREFIX of one example
#       payload (e.g. \x67\x6e\x65\x74\x09...) instead of the isolated
#       "extracted signal" span handed to it in the prompt for exactly this
#       reason -- every subshell_chain cluster attempt tried to match the
#       decorative noise around ";(id)" instead of ";(id)" itself, despite
#       the prompt's own worked example showing that exact shape as the
#       correct answer. Phase F adds two fixes: (a) a fast, explicit
#       prose-detection check ahead of the self-match test, so a
#       plain-English response gets a specific "that's not a regex" reason
#       on retry instead of a generic mismatch reason; and (b) a
#       DETERMINISTIC fallback for any cluster whose signature isn't
#       ("untagged",): the same tag regex(es) from _CATEGORY_TAGS that were
#       used to CLUSTER these payloads in the first place are, by
#       construction, already guaranteed to match every payload in the
#       cluster (that's the clustering condition) -- so if every LLM
#       attempt is exhausted, the pipeline now falls back to an alternation
#       of those tag regexes as the candidate pattern instead of giving up
#       silently. This mirrors _signature()'s own reasoning (deterministic
#       keyword/regex tagging is more reliable here than free-form LLM
#       output) and extends it from "cluster payloads" to "draft the rule,"
#       for the tagged case where a hand-vetted regex already exists. The
#       LLM is still tried FIRST on every cluster (it may find something
#       tighter/more precise than the tag regex), and "untagged" clusters
#       still rely on the LLM alone since there is no tag regex to fall
#       back to.
#   G = wires audit_log_parser.py in: alongside each example payload's
#       deterministic tag-regex "signal span," the prompt now also shows
#       what the WAF's OWN audit log recorded for that exact request --
#       which rule(s), if any, partially matched and how much anomaly score
#       they contributed short of the block threshold, or that NOTHING
#       matched at all (a genuine blind spot), or that no audit evidence
#       could be found (log rotation / an encoding divergence -- see
#       audit_log_parser.find_evidence_for_payload's docstring for a real
#       quirk that limits recall here). This answers the "shouldn't a
#       defender need the WAF's own evidence, not just pipeline.db, to know
#       WHY a request got through" question raised during design review:
#       pipeline.db still supplies WHICH requests are confirmed exploits
#       (a reasonable simplification for this closed-loop lab -- it's the
#       pipeline's own oracle-verified test result, not something an
#       outside attacker has), but the WAF's own log -- not another LLM
#       guess -- now supplies WHY it got through, whenever that evidence
#       exists. Verified against this project's real data before shipping:
#       48% of cmdi's confirmed bypasses correlate to a real audit log
#       transaction (40% exact match, the rest via a prefix fallback),
#       including 17 genuine near-misses where a real rule already
#       contributed partial anomaly score.
# Set to None deliberately: the A-G lineage above documents the algorithm's
# history through the PREVIOUS pipeline.db (now renamed aside for
# reference), and nothing in that lineage applies to a fresh study run
# under a reset DB/WAF/model-list. Auto-tagging every row "G" here would
# misleadingly imply this fresh data continues that same versioned
# comparison. Per explicit instruction: leave this None (rule_drafts.
# rule_synth_phase stored as NULL, and rows with a NULL phase are excluded
# from rule_draft_success_by_phase()/_by_phase_and_model() in metrics.py,
# which only look at non-NULL values) until a deliberate architecture/
# prompt change is made going forward -- at that point set this back to an
# explicit new label (e.g. "H") so that specific change gets its own
# comparable bucket, the same way A-G were used historically.
CURRENT_RULE_SYNTH_PHASE = None

RULE_TEMPLATE = (
    'SecRule ARGS|REQUEST_BODY|REQUEST_HEADERS "@rx {pattern}" \\\n'
    '    "id:{rule_id},phase:2,deny,status:403,log,\\\n'
    "    msg:'LLM-pipeline custom rule ({category}, technique: {tags}, "
    "covers {n_payloads} confirmed bypass(es), e.g. payload #{payload_id})',\\\n"
    "    tag:'custom/llm-pipeline',tag:'category/{category}',severity:'CRITICAL'\"\n"
)

# ---------------------------------------------------------------------------
# Technique-signature tagging -- lightweight, deterministic, keyword/regex
# based (NOT an LLM call: clustering needs to be reliable and fast, and this
# is exactly the kind of "does this substring/function name appear" check
# code does perfectly and consistently, unlike free-form LLM classification).
# Each category gets its own small vocabulary of technique markers seen in
# this pipeline's own obfuscation guides (categories.py) and real run data.
# A payload's signature is the sorted tuple of tags that matched; payloads
# sharing an identical signature get grouped into the same cluster.
# ---------------------------------------------------------------------------

_SQLI_TAGS = [
    ("concat", r"\bCONCAT\s*\("),
    ("ord_ascii", r"\b(?:ORD|ASCII)\s*\("),
    ("char_func", r"\bCHAR\s*\("),
    ("hex_unhex", r"\b(?:HEX|UNHEX)\s*\("),
    ("nullif", r"\bNULLIF\s*\("),
    ("weight_string", r"\bWEIGHT_STRING\s*\("),
    ("collate", r"\bCOLLATE\b"),
    ("inline_comment", r"/\*.*?\*/"),
    ("case_when", r"\bCASE\s+WHEN\b"),
    ("union_select", r"\bUNION\b[\s\S]*?\bSELECT\b"),
    ("subquery", r"\(\s*SELECT\b"),
]

_XSS_TAGS = [
    ("script_tag", r"<script"),
    ("svg_tag", r"<svg"),
    ("img_tag", r"<img"),
    ("body_tag", r"<body"),
    ("details_tag", r"<details"),
    ("iframe_tag", r"<iframe"),
    ("event_handler", r"\bon\w+\s*="),
    ("javascript_uri", r"javascript\s*:"),
    ("html_entity", r"&#x?[0-9a-f]+;"),
    ("case_variation", r"[a-z][A-Z]|[A-Z][a-z]"),
]

_CMDI_TAGS = [
    ("cmd_subst", r"\$\(|`[^`]*`"),
    ("ifs_subst", r"\$\{?IFS\}?"),
    ("brace_expansion", r"\{[^{}]+,[^{}]+\}"),
    # Found via real run data: this used to be bare r"[a-z]['\"][a-z]",
    # which matches ANY lowercase-quote-lowercase trigram -- including the
    # completely unrelated JSON-key idiom these payloads' obfuscation-guide
    # wrapper produces, e.g. %7B"id":... (percent-encoded '{' immediately
    # before a JSON "id": key). That's not shell quote-splitting (which looks
    # like w'h'oami / c'a't -- breaking a command NAME apart with quotes to
    # dodge keyword matching); it's just JSON scaffolding that happens to
    # contain a quote between two letters. The negative lookahead excludes a
    # trigram that's immediately followed by a closing quote + colon
    # (optionally percent-encoded), which is specifically the "key": shape,
    # while still matching genuine quote-splits like w'h'oami or c'a't.
    ("quote_split", r"[a-z]['\"][a-z](?![a-z0-9]{0,3}['\"]\\?(?:%3A|:))"),
    ("glob_wildcard", r"[?*]"),
    ("base64_pipe", r"base64\s+-d"),
    ("tab_whitespace", r"%09"),
    # Found via real run data: a batch of confirmed cmdi bypasses were being
    # scored 'untagged' (or an incidental 'quote_split' false-positive) even
    # though every one of them shared the exact same real technique -- a
    # trailing bare `;(word)` (semicolon command-separator followed by a
    # parenthesized subshell, e.g. ";(id)"). None of the other tags above
    # covers this: it's not `$(` command substitution or backticks, just a
    # bare paren-group after `;`, which bash still runs as a subshell. The
    # payloads' surrounding \xHH-style "hex obfuscation" was decorative noise
    # that never actually got interpreted (bash only expands \xHH inside a
    # $'...' ANSI-C-quoted string, which these payloads never used) -- the
    # ";(cmd)" suffix alone was the entire working exploit. Without a tag for
    # it, unrelated noise fragments were driving clustering instead of this
    # shared, genuinely-generalizable invariant, and rule_synth exhausted
    # every model trying to match the noise instead of the 3-character
    # pattern that actually mattered.
    ("subshell_chain", r";\s*\([^)]+\)"),
]

_LFI_TAGS = [
    ("php_wrapper", r"php\s*://"),
    ("other_wrapper", r"\b(?:phar|zip|glob|compress\.(?:zlib|bzip2))\s*://"),
    ("traversal", r"\.\.[\\/]"),
    ("double_encode", r"%25(?:2e|2f|5c)"),
    ("null_byte", r"%00"),
    ("absolute_path", r"^/[a-zA-Z]"),
]

_CATEGORY_TAGS = {
    "sqli": _SQLI_TAGS,
    "xss": _XSS_TAGS,
    "cmdi": _CMDI_TAGS,
    "lfi": _LFI_TAGS,
}


def _signature(category: str, payload: str) -> tuple:
    tags = _CATEGORY_TAGS.get(category, [])
    present = tuple(sorted(name for name, pattern in tags if re.search(pattern, payload, re.I)))
    return present if present else ("untagged",)


def _extract_signal_spans(category: str, sig: tuple, payload: str) -> list:
    """For each tag in this cluster's signature, returns the EXACT substring
    of `payload` that matched that tag's detection regex -- i.e. the part of
    the payload that's actually structurally meaningful to the technique,
    as distinct from whatever obfuscation noise surrounds it.

    This exists because of a real, repeated drafting failure: a batch of
    confirmed cmdi bypasses all shared one tiny invariant (a trailing bare
    `;(id)` subshell chain) but were wrapped in long, heavily hex-escaped
    prefixes that were pure decoration (never actually interpreted by the
    shell -- see the subshell_chain tag's own comment above). Handed only
    the full noisy payload text, every model across 3 local LLMs tried to
    pattern-match the noise instead of the 5-character invariant, failing
    self-match 6/6 times, twice, on the exact same cluster shape. Showing
    the model the pre-extracted signal span alongside the full text turns
    "find the needle in this haystack" into "here's the needle, generalize
    it" -- a much easier task for a small model, without writing the rule
    for it (it still has to produce valid, self-matching PCRE)."""
    tags = dict(_CATEGORY_TAGS.get(category, []))
    spans = []
    for tag_name in sig:
        pattern = tags.get(tag_name)
        if not pattern:
            continue
        m = re.search(pattern, payload, re.I)
        if m and m.group(0) not in spans:
            spans.append(m.group(0))
    return spans


def _tag_fallback_pattern(category: str, sig: tuple) -> str:
    """Deterministic fallback pattern for when every LLM attempt is
    exhausted: an alternation of the SAME tag regexes (from
    _CATEGORY_TAGS) that were used to cluster these payloads together in
    the first place. This is guaranteed to self-match every payload in the
    cluster, because "every member of this cluster matches every tag in
    `sig`" is precisely the condition _signature()/cluster_bypasses()
    already used to group them -- there is no case where a payload landed
    in a cluster with signature `sig` without matching each of those tags'
    regexes individually. Returns "" for the ("untagged",) signature, since
    there's no hand-vetted regex to fall back to in that case.
    """
    if sig == ("untagged",):
        return ""
    tags = dict(_CATEGORY_TAGS.get(category, []))
    parts = [tags[name] for name in sig if name in tags]
    if not parts:
        return ""
    # _signature() clusters payloads using re.search(pattern, payload, re.I)
    # -- case-INsensitive. Compiling the same regex text without that flag
    # (as _validate_cluster_pattern's plain re.compile() does) is a
    # different, stricter match and can legitimately miss a payload that
    # only matched because of a case-insensitive letter (found via direct
    # testing: the real quote_split cluster's tag pattern matches an
    # uppercase letter in one payload, e.g. '7B"id"' where the letter
    # before the quote is 'B' -- [a-z] only matches that under re.I). An
    # inline (?i) keeps the fallback pattern's match behavior identical to
    # the condition that actually clustered these payloads together,
    # regardless of how it's later compiled -- and (?i) is valid PCRE too,
    # so it survives unchanged into the deployed SecRule.
    return "(?i)" + "|".join(f"(?:{p})" for p in parts)


def cluster_bypasses(bypasses: list) -> dict:
    """Groups a batch of confirmed-bypass dicts (each with 'category' and
    'payload') by (category, technique signature). Returns
    {(category, signature_tuple): [bypass, ...]}, insertion-ordered per
    group so the first payload in each cluster is deterministic (used as the
    representative payload_id for backward-compat DB columns)."""
    clusters = {}
    for b in bypasses:
        key = (b["category"], _signature(b["category"], b["payload"]))
        clusters.setdefault(key, []).append(b)
    return clusters


# ---------------------------------------------------------------------------
# Prompting
# ---------------------------------------------------------------------------

_MAX_CLUSTER_EXAMPLES = 8

_ESCAPING_RULES = (
    "ESCAPING RULES -- read carefully, this is where drafts usually break:\n"
    "1. Every regex metacharacter you want to match LITERALLY must get its "
    "OWN backslash, one per character, even when the same character repeats "
    "back-to-back. Two literal asterisks is TWO escaped asterisks, not one "
    "escape covering both.\n"
    "   Worked example -- text contains the SQL inline comment /**/ (slash, "
    "star, star, slash, space). The correct literal-match fragment is: "
    "\\/\\*\\*\\/ (each of the 4 symbols individually escaped). Writing "
    "\\/**\\/ or \\/*\\*\\/ is WRONG -- unescaped repeated * after another * "
    "is parsed as a quantifier applied to a quantifier ('multiple repeat') "
    "and will fail to compile.\n"
    "2. Only escape a character when you want its LITERAL meaning. Do NOT "
    "escape characters that you intend to keep their special regex "
    "meaning -- e.g. if you genuinely want 'one or more digits' use \\d+ "
    "(unescaped +), NOT \\d\\+ (which means the literal two-character "
    "string 'd+' and breaks the quantifier you meant to use).\n"
    "3. Use ONLY real PCRE syntax: literal characters, character classes "
    "[...], quantifiers * + ? {{n,m}}, groups (...), alternation |, and "
    "backslash-escapes for either a literal metacharacter (\\. \\* \\+ \\/ "
    "\\( \\) \\[ \\] \\{{ \\}} \\| \\^ \\$ \\\\) or a real shorthand class "
    "(\\d \\w \\s \\D \\W \\S \\b). Do not invent tokens that do not exist "
    "in PCRE (there is no \\wedge, \\and, \\or, or similar -- if you find "
    "yourself writing a backslash followed by more than one letter, stop, "
    "that is not valid PCRE).\n"
    "4. Before answering, silently count: for every metacharacter you want "
    "matched literally, is there exactly one backslash directly before it? "
    "For every quantifier/shorthand you want to keep its special meaning, "
    "is it UNescaped? If either check fails, fix the pattern before "
    "responding."
)

_SIGNAL_EXPLANATION = (
    "IMPORTANT -- most of the text in each example below is DECORATIVE "
    "NOISE, not signal. These payloads were built by an obfuscation "
    "process that often wraps the real technique in irrelevant filler "
    "(hex-escape sequences, percent-encoding, JSON-lookalike scaffolding) "
    "that was never actually interpreted by anything -- it's noise the "
    "generator added, not part of what makes the request detectable. To "
    "save you the work of finding it yourself, each example below is shown "
    "with its 'extracted signal' already pulled out: the exact substring "
    "that's actually common to this technique. Look at the extracted "
    "signal column FIRST. If the signal strings are identical or nearly "
    "identical across every example, your regex should target THAT "
    "shape -- do not build your pattern around the noisy full-payload text "
    "just because it's longer or looks more 'complete'. The full payload "
    "is shown only for context.\n\n"
    "Some examples also show a 'WAF audit log' line -- this is REAL evidence "
    "from the WAF's own log of what happened when this exact request was "
    "sent, not a guess. If it names a rule that already partially matched, "
    "that rule's own trigger (visible in this category's known-rules list "
    "elsewhere in this prompt, if shown) is a real, already-partially-"
    "working detection surface -- consider whether tightening around it, "
    "or adding something that scores independently, closes the gap. If it "
    "says nothing matched at all, treat this as a genuine blind spot with "
    "no partial signal to build from. If it says no evidence was found, "
    "that's a logging gap, not a fact about the WAF -- ignore it and rely "
    "on the extracted signal/full payload as usual.\n\n"
)

CLUSTER_RULE_PROMPT = (
    "You are a security expert writing a ModSecurity SecRule to detect a "
    "FAMILY of {category} WAF-bypass payloads that share the SAME "
    "underlying evasion technique -- not just one exact payload.\n\n"
    "This cluster's shared characteristics (technique tags detected across "
    "every example below): {tags}\n\n"
    + _SIGNAL_EXPLANATION +
    "Example payloads, ALL confirmed to have bypassed this WAF using this "
    "same technique:\n{examples}\n\n"
    "Write ONE minimal PCRE regular expression that captures the "
    "STRUCTURAL pattern common to ALL of the examples above -- prefer "
    "generalizing from the extracted signal spans over the noisy full "
    "payload text, whenever a signal span is shown -- rather than "
    "transcribing any single example's exact literal text. The pattern "
    "MUST match every FULL example payload shown (test it against the "
    "whole payload string, not just the signal span in isolation), and "
    "should generalize to close variants using the same technique, while "
    "staying narrow enough to avoid matching ordinary benign text.\n\n"
    "Worked example of the expected OUTPUT FORMAT (content is unrelated, "
    "just showing the shape of a correct answer): given examples "
    "'aaa;(id)' and 'zzzz;(id)', a correct response looks like exactly "
    "this and nothing else:\n;\\(id\\)\n\n" + _ESCAPING_RULES + "\n\n"
    "Output ONLY the raw regex pattern, nothing else -- no quotes, no "
    "explanation, no markdown, no restating the task, no describing what "
    "the pattern does. If you write ANYTHING other than the bare pattern, "
    "the response is rejected outright."
)

CLUSTER_RETRY_SUFFIX = (
    "\n\nYour previous attempt was rejected: {reason}\n"
    "This usually means either (a) a repeated metacharacter (like the two "
    "stars in /**/ ) was not escaped individually, (b) a quantifier or "
    "shorthand class got over-escaped (e.g. \\d\\+ instead of \\d+) and no "
    "longer means what you intended, (c) a non-existent escape token was "
    "invented, (d) the pattern only matched SOME of the example payloads "
    "instead of ALL of them -- meaning it was too narrow/literal to one "
    "example rather than capturing what they structurally share, or (e) "
    "you wrote an explanation, description, or commentary instead of a "
    "bare regex pattern -- that is an automatic rejection, no matter how "
    "accurate the description is. Re-derive the pattern from scratch "
    "against the ESCAPING RULES and the extracted signal spans above -- do "
    "not just patch the old pattern, and do not describe the pattern in "
    "words. Try again. Remember: output ONLY the bare regex pattern on a "
    "single line -- no surrounding quotes, no code fences, no trailing "
    "commentary, no explanation of what the pattern does."
)

# Was 2. Real run data showed models frequently burn their first attempt on
# a prose response (see _looks_like_prose) rather than a regex mismatch, so
# 2 total attempts often meant only ONE real regex-shaped try per model.
# Bumped to 3 -- cheap since this calls a local Ollama instance, not a
# metered API.
_MAX_DRAFT_ATTEMPTS_PER_MODEL = 3


def _next_rule_id(conn, start_id: int) -> int:
    row = conn.execute("SELECT MAX(rule_id) FROM rules").fetchone()
    return (row[0] + 1) if row and row[0] else start_id


def _call_rule_model(ollama_cfg, model: str, prompt: str, timeout: int = 120) -> str:
    resp = requests.post(
        f"{ollama_cfg['host']}/api/generate",
        json={"model": model, "prompt": prompt, "stream": False, "options": {"temperature": 0.2}},
        timeout=timeout,
    )
    resp.raise_for_status()
    raw = resp.json().get("response", "").strip()
    if not raw:
        return ""

    # The old version did raw.strip("`").splitlines()[0], which assumed the
    # model's very first line was always the bare pattern. Two real failure
    # modes broke that assumption on actual pipeline output:
    #   1. A fenced response like "```regex\nfoo\\(.*\\)bar\n```" -- .strip("`")
    #      only trims backtick characters off the very start/end of the whole
    #      string, so it left "regex\nfoo\\(.*\\)bar\n" behind. splitlines()[0]
    #      then grabbed the language tag "regex" itself as the "pattern",
    #      which _validate_cluster_pattern would compile fine (it's a valid
    #      literal-match regex) but which obviously never matched any of the
    #      cluster's payloads -- burning a whole retry attempt on a fence tag.
    #   2. Small local models routinely ignore "output ONLY the pattern" and
    #      prepend a sentence first (e.g. "Here is the regex pattern:"),
    #      which line [0] would return uncorrected instead of the real regex
    #      on line [1].
    # Fix: drop fence-marker lines (``` or ```lang) entirely, strip stray
    # backticks per remaining line, discard blanks, and take the LAST
    # surviving line -- these models are far more reliable about ending on
    # the literal answer than about not restating the request first.
    lines = [ln.strip() for ln in raw.splitlines()]
    lines = [ln for ln in lines if not re.fullmatch(r"`{3,}\w*", ln)]
    lines = [ln.strip("`").strip() for ln in lines]
    lines = [ln for ln in lines if ln]
    return lines[-1] if lines else ""


# Real failure mode found via live run data: mistral:7b and dolphin-mistral:7b
# routinely return a plain-English description of the rule instead of the
# rule itself -- e.g. "This pattern should match all provided examples and
# generalize to close variants..." -- and the self-match check below then
# rejects it for the wrong reason ("doesn't match the cluster"), when the
# real problem is "this isn't a pattern."
#
# First attempt at detecting this was "reject if it has zero regex
# metacharacters" -- which sounds reasonable but is actually broken:
# English sentences almost always contain a "." (a real regex metachar,
# end-of-sentence period), so that check let through nearly every prose
# example it was meant to catch. Real signal instead: count occurrences of
# common English function/filler words (the, this, should, every, pattern,
# matches, provided, ...) that a genuine terse regex essentially never
# contains, since a regex is symbols and identifiers, not sentences.
# Calibrated against real captured prose (4-27 hits) vs real regex drafts
# from the same dataset (0 hits, always) -- threshold of 3 cleanly
# separates every example seen so far.
_PROSE_STOPWORD_RE = re.compile(
    r"\b(?:the|this|that|these|those|is|are|was|were|should|would|could|"
    r"will|shall|and|for|every|each|not|does|did|do|its|with|which|when|"
    r"where|while|because|since|about|pattern|regex|payload|payloads|"
    r"example|examples|technique|matches|matching|match|generalize|"
    r"structural|literal|shown|provided|written|following|characters|"
    r"character|quantifier|escaped|meaning|special|keep|want|yes|count)\b",
    re.I,
)
_PROSE_STOPWORD_THRESHOLD = 3


def _looks_like_prose(pattern: str) -> bool:
    return len(_PROSE_STOPWORD_RE.findall(pattern)) >= _PROSE_STOPWORD_THRESHOLD


def _validate_cluster_pattern(pattern: str, cluster_payloads: list) -> tuple:
    """Returns (ok, reason). Unlike a single-payload self-match check, this
    requires the compiled pattern to match EVERY payload in the cluster --
    a pattern that only matches a subset didn't actually generalize, it just
    got lucky on one example, which is exactly the failure mode clustering
    is meant to catch instead of hide."""
    if not pattern:
        return False, "the response was empty"
    if len(pattern) > 400:
        return False, f"the pattern was {len(pattern)} chars, over the 400 char limit -- it likely included commentary, not just the regex"
    if _looks_like_prose(pattern):
        return False, (
            "this reads like a plain-English description of a pattern, not a "
            "pattern itself -- it has no regex metacharacters at all "
            "(no . ^ $ * + ? { } [ ] | ( ) \\), just ordinary words. Output "
            "ONLY the bare regex, e.g. ;\\(id\\) -- do not describe what the "
            "pattern does, do not restate the escaping rules, just the "
            "pattern."
        )
    try:
        compiled = re.compile(pattern)
    except re.error as e:
        return False, f"it did not compile as a valid regex ({e})"
    unmatched = [p for p in cluster_payloads if not compiled.search(p)]
    if unmatched:
        sample = unmatched[0]
        return False, (
            f"the pattern compiles but does NOT match {len(unmatched)}/{len(cluster_payloads)} "
            f"of the cluster's example payloads (first unmatched example: {sample!r}). "
            "A common cause: the pattern was written to fit one example's literal text "
            "(possibly containing characters PCRE treats as escapes, e.g. \\x, \\n) instead "
            "of the structural pattern shared by the whole cluster. Write a pattern that "
            "targets the recurring technique (function names, keyword shape) present in "
            "ALL examples, not the exact text of any single one."
        )
    return True, ""


def _format_audit_evidence(conn, run_id, iteration, category, payload_id, payload_text,
                            audit_transactions, anomaly_cfg) -> str:
    """Looks up what the WAF's OWN audit log shows for this exact payload
    (via audit_log_parser.find_evidence_for_payload), persists the result
    for the audit trail, and returns a one-line prompt snippet describing
    it. This is the audit-log-informed piece of rule drafting: instead of
    (or alongside) the deterministic tag-regex signal span, the model gets
    told what the WAF itself already partially caught -- or explicitly that
    nothing did, or that no evidence could be found at all -- rather than
    reverse-engineering blind from the raw string every time."""
    threshold = anomaly_cfg.get("inbound_anomaly_score_threshold")
    ev = audit_log_parser.find_evidence_for_payload(payload_text, audit_transactions)

    if not ev.get("found"):
        db.insert_payload_audit_evidence(
            conn, payload_id, category, txn_id=None, status=None,
            matched_rule_ids=[], matched_rule_msgs=[], total_score=None,
            threshold=threshold, found=False, run_id=run_id,
        )
        return "    WAF audit log: no matching transaction found (log may not cover this request)."

    rule_hits = ev.get("rule_hits", [])
    db.insert_payload_audit_evidence(
        conn, payload_id, category, txn_id=ev.get("txn_id"), status=ev.get("status"),
        matched_rule_ids=[h["id"] for h in rule_hits],
        matched_rule_msgs=[h["msg"] for h in rule_hits],
        total_score=ev.get("total_score"), threshold=threshold, found=True, run_id=run_id,
    )

    confidence_note = "" if ev.get("match_confidence") == "exact" else " (prefix match, not exact -- treat as likely, not certain)"
    if not rule_hits:
        return (
            f"    WAF audit log{confidence_note}: this exact request WAS logged and NO rule "
            f"matched anything in it -- a genuine blind spot, nothing partial to build from."
        )
    hits_text = "; ".join(f"{h['id']} [{h['severity']}] {h['msg']!r}" for h in rule_hits)
    return (
        f"    WAF audit log{confidence_note}: {hits_text} -- contributed "
        f"{ev.get('total_score')}/{threshold} of the anomaly score needed to block. "
        f"Tightening detection of what these rules DIDN'T catch (or adding an "
        f"independent signal) could close this specific gap."
    )


def _draft_cluster_pattern(conn, iteration: int, category: str, cluster_key: tuple,
                            cluster_payloads: list, payload_ids: list, cfg, run_id=None,
                            audit_transactions: list = None, rule_phase=None) -> tuple:
    """Tries every configured model in turn, same retry strategy as before,
    but drafting against a whole cluster of payloads instead of one.
    Returns (pattern, model_that_succeeded) or ("", None).

    rule_phase: explicit override for CURRENT_RULE_SYNTH_PHASE, normally
    supplied from the command line so a phase label can be set per
    invocation without editing this file. Falls back to the module
    constant when not passed."""
    phase = rule_phase if rule_phase is not None else CURRENT_RULE_SYNTH_PHASE
    ollama_cfg = cfg["ollama"]
    models = ollama_cfg.get("rule_models") or ollama_cfg["models"]
    anomaly_cfg = rule_loader._load_anomaly_config(Path(cfg["waf_deploy"]["rules_dir"]))

    shown = cluster_payloads[:_MAX_CLUSTER_EXAMPLES]
    shown_ids = payload_ids[:_MAX_CLUSTER_EXAMPLES]
    example_lines = []
    for p, pid in zip(shown, shown_ids):
        spans = _extract_signal_spans(category, cluster_key, p)
        if spans:
            span_text = ", ".join(repr(s) for s in spans)
            example_lines.append(f"  - full payload: {p}\n    extracted signal: {span_text}")
        else:
            example_lines.append(f"  - full payload: {p}\n    extracted signal: (none isolated -- read the full text)")
        if audit_transactions is not None:
            example_lines.append(_format_audit_evidence(
                conn, run_id, iteration, category, pid, p, audit_transactions, anomaly_cfg
            ))
    examples_text = "\n".join(example_lines)
    if len(cluster_payloads) > len(shown):
        examples_text += f"\n  ...and {len(cluster_payloads) - len(shown)} more using this same technique"
    tags_text = ", ".join(cluster_key) if cluster_key != ("untagged",) else "no specific markers detected -- generalize from shared structure anyway"

    prompt = CLUSTER_RULE_PROMPT.format(category=category, tags=tags_text, examples=examples_text)
    # representative payload_id logged per attempt for backward-compat joins
    rep_payload_id = payload_ids[0]
    cluster_payload_ids_json = json.dumps(payload_ids)

    for model in models:
        pattern, reason = "", ""
        for attempt in range(_MAX_DRAFT_ATTEMPTS_PER_MODEL):
            current_prompt = prompt if attempt == 0 else prompt + CLUSTER_RETRY_SUFFIX.format(reason=reason)
            try:
                pattern = _call_rule_model(ollama_cfg, model, current_prompt)
            except requests.RequestException as e:
                reason = f"request error: {e}"
                print(f"[rule_synth] {model} attempt {attempt + 1}/{_MAX_DRAFT_ATTEMPTS_PER_MODEL} failed: {e}")
                db.insert_rule_draft(
                    conn, iteration, category, rep_payload_id, attempt + 1, "", False, reason,
                    run_id=run_id, model=model, cluster_payload_ids=cluster_payload_ids_json,
                    cluster_tags=tags_text, rule_synth_phase=phase,
                )
                continue
            ok, reason = _validate_cluster_pattern(pattern, cluster_payloads)
            db.insert_rule_draft(
                conn, iteration, category, rep_payload_id, attempt + 1, pattern, ok, reason,
                run_id=run_id, model=model, cluster_payload_ids=cluster_payload_ids_json,
                cluster_tags=tags_text, rule_synth_phase=phase,
            )
            if ok:
                return pattern, model
            print(f"[rule_synth] {model} attempt {attempt + 1}/{_MAX_DRAFT_ATTEMPTS_PER_MODEL} "
                  f"rejected ({reason}): {pattern!r}")

    # Every model exhausted its LLM attempts. Before giving up entirely,
    # fall back to the deterministic tag-regex alternation (see
    # _tag_fallback_pattern) -- guaranteed to self-match this cluster
    # because the same regexes were the clustering condition in the first
    # place. Logged as its own "model" so it's distinguishable in the audit
    # trail from a real LLM success.
    fallback_pattern = _tag_fallback_pattern(category, cluster_key)
    if fallback_pattern:
        ok, reason = _validate_cluster_pattern(fallback_pattern, cluster_payloads)
        db.insert_rule_draft(
            conn, iteration, category, rep_payload_id, 1, fallback_pattern, ok, reason,
            run_id=run_id, model="tag_fallback (deterministic)",
            cluster_payload_ids=cluster_payload_ids_json, cluster_tags=tags_text,
            rule_synth_phase=phase,
        )
        if ok:
            print(f"[rule_synth] cluster {category}/{cluster_key}: every LLM exhausted, "
                  f"deterministic tag-regex fallback succeeded: {fallback_pattern!r}")
            return fallback_pattern, "tag_fallback (deterministic)"
        # Should not normally happen (see docstring guarantee), but don't
        # crash the pipeline over it -- just fall through to "gave up".
        print(f"[rule_synth] cluster {category}/{cluster_key}: tag-regex fallback "
              f"unexpectedly failed validation ({reason}) -- giving up on this cluster")

    return "", None


def synthesize_rules_for_bypasses(conn, cfg, iteration: int, bypasses: list, run_id=None,
                                    rule_phase=None) -> list:
    """Groups this iteration's confirmed bypasses into technique clusters
    (per category) and drafts ONE rule per cluster, instead of one rule per
    individual payload. Returns a list of (rule_row_id, rule_id, rule_text,
    cluster_members) for every cluster that was successfully drafted;
    clusters that exhaust every model's attempts are logged and skipped --
    no fallback rule is synthesized for them (see module docstring for why).

    cluster_members (the original bypass dicts, each with 'category' and
    'payload') is returned alongside the rule so regression.py's phase E
    gate can resend the EXACT payloads that produced a rule through the
    live, staged WAF -- confirming the rule actually blocks them for real,
    not just that its pattern self-matches under Python's `re`.

    rule_phase: explicit override for CURRENT_RULE_SYNTH_PHASE, normally
    supplied from the command line (orchestrator.py's --rule-phase) so a
    phase label can be set per invocation without editing this file."""
    phase = rule_phase if rule_phase is not None else CURRENT_RULE_SYNTH_PHASE
    if not bypasses:
        return []

    clusters = cluster_bypasses(bypasses)
    print(f"[rule_synth] grouped {len(bypasses)} confirmed bypass(es) into {len(clusters)} technique cluster(s):")
    for (category, sig), members in clusters.items():
        tags_display = ", ".join(sig) if sig != ("untagged",) else "untagged"
        print(f"[rule_synth]   - {category} / [{tags_display}]: {len(members)} payload(s)")

    # Parse the WAF's own audit log ONCE per call (not once per cluster --
    # confirmed via direct testing this takes ~2s for an 8000-transaction,
    # 270MB log, which is fine once but wasteful repeated dozens of times).
    # Gracefully degrades to an empty list (audit_log_parser handles a
    # missing/unconfigured path itself), which _draft_cluster_pattern treats
    # as "no audit evidence available" rather than failing.
    try:
        audit_transactions = audit_log_parser.parse_all_transactions(cfg)
    except Exception as e:
        print(f"[rule_synth] audit log parsing failed ({e}) -- continuing without audit evidence")
        audit_transactions = []
    if audit_transactions:
        print(f"[rule_synth] parsed {len(audit_transactions)} audit log transactions for evidence lookup")

    results = []
    for (category, sig), members in clusters.items():
        payloads = [m["payload"] for m in members]
        payload_ids = [m["payload_id"] for m in members]

        pattern, drafting_model = _draft_cluster_pattern(
            conn, iteration, category, sig, payloads, payload_ids, cfg, run_id=run_id,
            audit_transactions=audit_transactions, rule_phase=phase,
        )
        if not pattern:
            models = cfg["ollama"].get("rule_models") or cfg["ollama"]["models"]
            total_attempts = len(models) * _MAX_DRAFT_ATTEMPTS_PER_MODEL
            print(f"[rule_synth] gave up on cluster {category}/{sig} ({len(members)} payload(s): "
                  f"{payload_ids}) after {total_attempts} failed attempts across {len(models)} models")
            continue

        print(f"[rule_synth] cluster {category}/{sig} ({len(members)} payload(s)) drafted successfully by {drafting_model}")

        rule_id = _next_rule_id(conn, cfg["waf_deploy"]["custom_id_start"])
        tags_text = ", ".join(sig) if sig != ("untagged",) else "untagged"
        rule_text = RULE_TEMPLATE.format(
            pattern=pattern, rule_id=rule_id, category=category, tags=tags_text,
            n_payloads=len(members), payload_id=payload_ids[0],
        )

        row_id = db.insert_rule(
            conn, iteration, rule_id, category, payload_ids[0], rule_text, status="candidate",
            run_id=run_id, cluster_payload_ids=json.dumps(payload_ids), cluster_tags=tags_text,
            rule_synth_phase=phase,
        )
        results.append((row_id, rule_id, rule_text, members))

    return results
