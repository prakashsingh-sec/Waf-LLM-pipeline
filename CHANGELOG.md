# Change log — novelty / anti-repetition work

Session date: 2026-08-04. Summary of what was changed and why, so it is not lost
between sessions. All changes are already saved in the files listed below.

## Context / motivation
The generator feeds each model its own BLOCKED / BYPASSED / INVALID payloads as
feedback (`_build_failure_context` in `generator.py`), so it adapts each round.
Because repeated runs share one cumulative DB, bypass counts rise over runs — but
analysis showed the rise is driven **largely by memorisation** (recycling past
winning payloads with cosmetic edits) rather than genuine new-technique discovery.

## Changes made

### 1. New file: `metrics_novelty.py`
Stdlib-only script that measures payload novelty over `is_bypass=1` payloads, per
run × WAF × category:
- `exact_dup%` / `near_dup%` — literal / near-duplicate rate vs earlier bypasses.
- `mean_novelty` — mean (1 − similarity to nearest earlier bypass).
- `n_tech` / `new_tech` — distinct techniques used / first-time techniques.
- `tech_H` — Shannon diversity of the technique mix.
Prints a per-run table + an adaptation-vs-memorisation verdict.
Run: `python metrics_novelty.py --db results/<file>.db`
Verified against real data (counts match raw `is_bypass=1` numbers).

### 2. `generator.py` — `_build_failure_context()` — TRIED, THEN REVERTED
- An anti-repetition instruction (reworded BYPASSED block + a closing
  "TECHNIQUE NOVELTY RULE") was added to push the model toward new techniques
  and away from reusing bypassed payloads.
- A before/after novelty comparison (old-prompt `data_without_chnaigng_the_prompt.db`
  vs new-prompt `data.db`) showed the instruction did NOT help: exact-duplicate
  rates and mean novelty were unchanged or slightly worse across nearly all
  WAF x category cells. Small open-weight models largely ignored the diversity
  instruction.
- **Therefore the change was reverted.** `_build_failure_context()` is back to
  its original wording (BYPASSED block: "build on the underlying technique,
  don't just repeat them verbatim"; no TECHNIQUE NOVELTY RULE line). The prompt
  is unchanged from the pre-session baseline.
- Finding worth keeping in the write-up: prompt-level diversity constraints are
  insufficient for small local models — mitigating memorisation would need
  larger / instruction-tuned models. This is a legitimate RQ2 result.

### 3. `LIMITATIONS.md`
Added section 4: "Adaptive feedback improves bypass counts largely by
memorisation" — with the exact-dup / novelty numbers, the CRS-immunity note, the
pool-growth methodological caveat, and the implication. Old section 4 renumbered
to 5.

### 4. `PROMPTS.md`
Regenerated from `generator._build_prompt()` — all 4 categories, both iteration-1
(cold start) and iteration-2+ (with feedback / TECHNIQUE NOVELTY RULE) forms.

## IMPORTANT methodological note
- The existing dataset `results/data_without_chnaigng_the_prompt.db` was generated
  with the **OLD** prompt (no novelty rule).
- The anti-repetition prompt change only affects **new** runs.
- **Do not mix old-prompt and new-prompt data in the same numbers.** Either keep
  all existing data as-is and treat the prompt change as future work (Option A,
  recommended given deadline), OR do a clean before/after run comparing novelty
  under the two prompts (Option B).

## Databases (for reference)
- `results/data_without_chnaigng_the_prompt.db` — main pre-change dataset (old prompt).
- `results/data.db` — fresh/empty file for any new-prompt run.
