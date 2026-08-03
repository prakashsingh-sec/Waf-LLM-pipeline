"""Benign traffic generator -- trains open-appsec's contextual-ML engine.

open-appsec learns a per-application baseline of NORMAL traffic and blocks
deviations from it. A freshly-reset agent sits at 'Kindergarten' and blocks
almost nothing because it doesn't yet know what normal looks like for DVWA
(it even labels attacks 'legitimate' -- confirmed via the tuning tool:
0 Critical / 0 High confidence requests). ONLY legitimate, DIVERSE traffic
advances the learning level -- attack payloads do NOT train it.

This fires realistic, benign requests at DVWA THROUGH the open-appsec proxy
(port 8083 by default) so the engine can build its baseline. Diversity
matters as much as volume: open-appsec tracks unique URLs and sources, so
this rotates across many endpoints, many legitimate parameter values, AND
many synthetic source IPs (via X-Forwarded-For) rather than hammering one
request from one apparent source.

NOTE on X-Forwarded-For: when running everything on a single Docker host,
every request's real connection IP is the Docker gateway (e.g. 192.168.65.1)
-- open-appsec's confidence engine requires multiple distinct sources to
build confidence per indicator ("not enough sources for key: ..." in the
smartsync logs otherwise). This script spoofs a rotating X-Forwarded-For
header from a fixed pool of fake IPs so the engine sees genuine source
diversity. This ONLY has an effect if local_policy.yaml's source-identifiers
is configured to read x-forwarded-for (default is raw sourceip) -- apply and
reload the policy first, or this header will simply be ignored.

IMPORTANT expectations:
  - Learning is TIME-based as well as volume-based. The tuning tool updates
    only every ~10 min, and climbing Kindergarten -> Elementary -> High
    School -> Graduate takes sustained, varied traffic over time (think
    hours and many thousands of requests), not a quick burst. 1000 requests
    in one go will likely NOT graduate it -- it's a start, not a finish.
  - Check progress with the tuning tool between/after runs:
      docker run --rm -it --platform linux/amd64 --network dvwa_dvwa \
        -v "$PWD/open-appsec-tuning-tool:/tool" \
        -v /var/run/docker.sock:/var/run/docker.sock \
        docker:cli /tool -env docker -tuning-host appsec-tuning-svc -agent appsec-agent
    -> option [1], watch 'Learning Level' and 'Unique Urls'/'Unique Sources'.

Run examples:
  python benign_traffic.py --count 3000
  python benign_traffic.py --duration 120        # run 2 hours, unlimited count
  python benign_traffic.py --base-url http://localhost:8083 --count 5000 --delay 0.1
"""

import argparse
import random
import time
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import DVWAClient  # noqa: E402  (reuse the proven DVWA login flow)


def build_query(params: dict) -> str:
    return "&".join(f"{quote(str(k))}={quote(str(v))}" for k, v in params.items())


# Fixed pool of fake source IPs, generated once per run. Reused across
# requests (not one-off per request) so each "source" repeats enough times
# to look like a real, recurring user to the ML engine rather than a
# one-off origin that never satisfies the minimum-sources threshold.
FAKE_SOURCE_POOL = [
    f"192.{random.randint(10, 50)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
    for _ in range(100)
]


def xff_headers() -> dict:
    return {"X-Forwarded-For": random.choice(FAKE_SOURCE_POOL)}


# Benign request templates: (method, path, needs_token, {param: [legit values]}).
# Every value here is a NORMAL, legitimate use of the app -- integer ids,
# real-looking names, a valid ping target, existing include files, plain
# guestbook messages. This is what teaches open-appsec "normal". Rotating
# across endpoints + values gives the URL/source/param diversity the ML
# engine needs to advance past Kindergarten.
TEMPLATES = [
    ("GET",  "/vulnerabilities/sqli/",  False, {"id": ["13", "21", "32", "231", "98", "10", "4222","'"], "Submit": ["Submit"]}),
    ("GET",  "/vulnerabilities/xss_r/", False, {"name": ["Johvn", "Alisce", "Boeb", "Pra Sin", "test", "hello wod", "Ma Jane"]}),
    ("POST", "/vulnerabilities/xss_s/", False, {"txtName": ["John", "Alice", "Bob", "Sam"], "mtxMessage": ["hel", " site", "niwork", "hi team", "thanks for sharing"], "btnSign": ["Sign Guestbook"]}),
    ("POST", "/vulnerabilities/exec/",  True,  {"ip": ["127.0.1.1", "192.168.0.5", "7.7.7.7", "10.1.0.1", "2.2.2.2"], "Submit": ["Submit"]}),
    ("GET",  "/vulnerabilities/fi/",    False, {"page": ["include.php", "file1.php", "file2.php", "file4.php"]}),
    ("GET",  "/vulnerabilities/brute/", False, {"username": ["admiadsn", "gordonbasd", "pablasdo"], "password": ["pasdassword", "aadsbc123", "ledsadtmein"], "Login": ["Login"]}),
    ("GET",  "/index.php",              False, {}),
    ("GET",  "/about.php",              False, {}),
    ("GET",  "/instructions.php",       False, {}),
    ("GET",  "/security.php",           False, {}),
    ("GET",  "/vulnerabilities/csrf/",  False, {}),
    ("GET",  "/vulnerabilities/exec/",  False, {}),   # just view the page
    ("GET",  "/vulnerabilities/sqli_blind/", False, {"id": ["9", "10", "111", "213"], "Submit": ["Submit"]}),
]


def pick_params(opts: dict) -> dict:
    return {k: random.choice(v) for k, v in opts.items()}


def run(base_url: str, count: int, duration_min: int, delay: float):
    client = DVWAClient(base_url, "admin", "password", "low")
    sess = client.session
    print(f"[benign] logged in to {base_url}; sending benign traffic "
          f"(count={count or 'unlimited'}, duration={duration_min or 'n/a'}min)...")
    print(f"[benign] rotating across {len(FAKE_SOURCE_POOL)} synthetic source IPs via X-Forwarded-For")

    start = time.time()
    deadline = start + duration_min * 60 if duration_min else None
    sent = 0
    while True:
        if count and sent >= count:
            break
        if deadline and time.time() >= deadline:
            break

        method, path, needs_token, opts = random.choice(TEMPLATES)
        params = pick_params(opts)
        headers = xff_headers()
        try:
            if method == "GET":
                q = build_query(params)
                url = f"{base_url}{path}" + (f"?{q}" if q else "")
                sess.get(url, timeout=15, headers=headers)
            else:
                if needs_token:
                    params["user_token"] = client._get_token(path)
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                sess.post(f"{base_url}{path}", data=params, timeout=15,
                          headers=headers)
            sent += 1
            if sent % 200 == 0:
                el = int(time.time() - start)
                print(f"[benign] sent {sent} benign requests ({el}s elapsed)")
        except Exception as e:
            print(f"[benign] request error (continuing): {e}")

        time.sleep(delay)

    el = int(time.time() - start)
    print(f"\n[benign] done: {sent} benign requests in {el}s. Learning updates every "
          f"~10 min -- re-check the tuning tool's 'Learning Level' after a short wait, "
          f"and run this again if it's still Kindergarten/Elementary.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://localhost:8083",
                    help="open-appsec proxy URL -- traffic MUST go through it to train it")
    ap.add_argument("--count", type=int, default=3000,
                    help="number of benign requests to send (0 = unlimited, use --duration)")
    ap.add_argument("--duration", type=int, default=0,
                    help="minutes to run instead of a fixed count (0 = use --count)")
    ap.add_argument("--delay", type=float, default=0.0,
                    help="seconds between requests (default 0.15)")
    args = ap.parse_args()
    run(args.base_url, args.count, args.duration, args.delay)
