# Reference Reading List — WAF Bypass / LLM Payload Generation

Collected for the thesis's related-work section, supporting the finding that
XSS/LFI bypass rates converge near zero against OWASP CRS at PL1 while SQLi
does not, and situating this pipeline within existing LLM/ML-driven WAF
evasion research.

## Directly on-topic (LLM/RL-driven WAF evasion)

- [Generating evasive payloads for assessing Web Application Firewalls with Reinforcement Learning and Pre-trained Language Models](https://isj.vn/index.php/journal_STIS/article/view/1128) — Bao, Cong Duc, Duy (2025), *Journal of Science and Technology on Information Security*. DEG-WAF framework: pretrained LLM generator + RL reward model approximating WAF behavior + grammar-constrained sampler. Closest methodological match to this thesis's generator/oracle/feedback-loop design.
- [Evading Web Application Firewalls with Reinforcement Learning](https://openreview.net/pdf?id=m5AntlhJ7Z5) — Wang et al. RL-driven WAF evasion, same genre as DEG-WAF.

## Empirical CRS evaluation

- [An empirical study on the evaluation and enhancement of OWASP CRS (Core Rule Set) in ModSecurity](https://www.sciencedirect.com/science/article/abs/pii/S0167404825004031) — *Computers & Security*, Oct 2025. Baseline CRS detection precision measured at 60.54%, rising to 97.46% after adding 146 custom rules targeting gaps in default CRS coverage. Useful nuance/counterweight: CRS is not uniformly airtight across all attack classes, so this thesis's near-zero XSS/LFI result should be framed as specific to this narrow injection context (single GET param, PL1, DVWA's simple sinks).

## Adversarial ML-WAF evasion (SQLi-focused, methodological ancestors)

- [WAF-A-MoLE: Evading Web Application Firewalls through Adversarial Machine Learning](https://arxiv.org/abs/2001.01952) — Demetrio et al. (2020), ACM SAC. Foundational mutation-based fuzzer for ML-WAF evasion; cited by nearly every later paper in this space.
- [ModSec-AdvLearn: Countering Adversarial SQL Injections with Robust Machine Learning](https://arxiv.org/pdf/2308.04964)
- [BWAFSQLi: Bypassing Web Application Firewall with Adversarial SQL Injections](https://dl.acm.org/doi/pdf/10.1145/3788286) — reports adversarial bypass rate increases up to 93.39% (gray-box) / 58.49% (black-box) against ML-based WAFs. Useful contrast point: signature/heuristic WAFs (CRS) and ML-based WAFs fail in different ways.

## Primary source (CRS design intent, not academic but load-bearing)

- [CRS Project FAQ](https://coreruleset.org/faq/) — states PL1 is explicitly not meant to catch everything; PL2+ reserved for "advanced and obfuscated attacks which may evade the rules of PL1." Directly supports the paranoia-level argument (this deployment runs PL1 per its own docker-compose.yaml).
- [CRS Documentation](https://coreruleset.org/docs/index.print)

## Documented gap (intellectual honesty citation)

- [GitHub Issue #1705: XSS bypass with a payload not containing "script"](https://github.com/SpiderLabs/owasp-modsecurity-crs/issues/1705) — real, maintainer-acknowledged edge case in the exact ruleset under test. Shows "near-zero" isn't "provably zero forever," just empirically robust under this pipeline's specific test conditions.
