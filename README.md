# WAF LLM Pipeline

How well do three web application firewalls (WAFs) stop attack payloads written by small LLMs running on a laptop?

This pipeline generates payloads with six local models, sends them through each WAF, and checks whether the attack really worked. I built it for my MSc Cybersecurity practicum at National College of Ireland.

## Results

Each WAF received the same 3,449 LLM-generated payloads: SQL injection, cross-site scripting (XSS), command injection and local file inclusion (LFI).

| WAF | Detection approach | Blocked | Bypassed (95% CI) |
|---|---|---|---|
| ModSecurity + OWASP CRS | Rules, paranoia level 1 | 99.2% | 0.1% (0.1–0.3) |
| SafeLine | Semantic analysis | 66.9% | 15.8% (14.6–17.1) |
| open-appsec, untrained | Machine learning | 0.0% | 65.9% (64.3–67.5) |

The remaining payloads got through but were not working exploits, so they do not count as bypasses.

> **Read the open-appsec row with care.** It blocked nothing in this lab. It is designed to learn from varied real traffic, which a single-machine lab could not provide. This result describes an untrained deployment, not the product or machine learning WAFs in general.

### Other findings

- **LLM payloads beat public lists against SafeLine** in all four attack types. For SQL injection, 25.5% bypassed it, compared with 16.2% of public payloads.
- **Public lists did better in some cases.** For command injection against CRS, 5.7% of public payloads got through, compared with 0.7% of LLM payloads.
- **Code models wrote more working payloads:** 67.4% were valid, compared with 59.0% for general models. Their bypass rates were close (28.1% and 26.5%), with overlapping confidence intervals.
- **Models often repeated themselves.** 23.8% of bypassing payloads were exact repeats, ranging from 0.8% (llama3.1) to 39.7% (codellama).

## How it works

1. **Generate.** Six Ollama models write payloads. The prompt never names the WAF.
2. **Send.** Each payload goes through every WAF, and also straight to the target with no WAF.
3. **Classify.** Each result is detected, bypassed, or unblocked but not an exploit.
4. **Adapt.** In the next iteration, each model sees which earlier payloads were blocked, bypassed or invalid.

A payload counts as a bypass only if all three are true:

- it works against the target with no WAF
- the WAF does not block it
- the exploit still succeeds through the WAF

Without these checks, broken payloads that slip through would make a WAF look weaker than it is.

## Repository layout

| File | Purpose |
|---|---|
| `orchestrator.py` | Runs the generate, send and classify loop |
| `run_repeated.py` | Repeats the full run several times |
| `generator.py` | Builds prompts and calls the models |
| `harness.py` | Logs in to the target and sends payloads down each path |
| `categories.py` | Defines the attack types and how success is checked |
| `classifier.py` | Decides whether each payload is a confirmed bypass |
| `db.py` | SQLite storage |
| `run_baseline.py` | Tests public payload lists for comparison |
| `metrics*.py`, `objective4_tools.py` | Calculate metrics and draw figures |
| `static_test/` | Public payload lists |

## Running it

You need Python 3.9+, Ollama, and your own local containers for the target, [DVWA](https://github.com/digininja/DVWA), and the WAFs. Container setup is not included here.

| Service | Address |
|---|---|
| DVWA, no WAF (security level: low) | `localhost:4280` |
| ModSecurity + CRS | `localhost:8080` |
| SafeLine | `localhost:8082` |
| open-appsec | `localhost:8083` |

Pull the models listed in `config.yaml` with `ollama pull`, then add `"lfi"` to `pipeline.categories` in that file to cover all four attack types.

```bash
pip install -r requirements.txt

# LLM payloads: six runs of two iterations
python run_repeated.py --config config.yaml --repeats 6 --iterations 2

# Public payload lists
python run_baseline.py --config config_baseline.yaml
python metrics_baseline.py --db results/baseline_final.db
```

LLM output varies, so a new run will not reproduce these numbers exactly.

## Limitations

- **False positives were not measured.** CRS blocked almost everything, but this study does not show how much legitimate traffic it would also block.
- **One configuration per WAF.** Different tuning could change the results.
- **One deliberately vulnerable target** at its lowest security level, all on one machine.
- **Small local models only.** Larger commercial models may perform differently.
- **Raw results are not included** in this repository.

## Responsible use

All testing ran against a deliberately vulnerable application in a local lab. Only use this on systems you own or have written permission to test.

## Credits

Public payloads come from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) and [SecLists](https://github.com/danielmiessler/SecLists).
