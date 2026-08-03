"""Decisive test for the double-Set-Cookie mystery: a single GET to
login.php returns TWO separate `Set-Cookie: PHPSESSID=...` headers. Every
HTTP client (browsers included) just keeps the LAST one per standard
cookie-jar semantics -- but if the CSRF token in the page body was actually
rendered against the FIRST session instead, that's a mismatch baked into a
single response, and no amount of extra warm-up requests fixes it.

This script extracts both raw Set-Cookie values (not merged/deduped like
`requests.Session` does) and tries logging in under EACH one independently,
so we know empirically which session (if either) the scraped token
actually belongs to.

Run: python debug_multi_cookie.py --url http://localhost:4280
"""

import argparse
import re

import requests

TOKEN_RE = re.compile(r"user_token['\"]\s+value=['\"]([a-f0-9]+)['\"]")


def get_all_set_cookie(resp):
    raw_headers = resp.raw.headers
    if hasattr(raw_headers, "get_all"):
        return raw_headers.get_all("Set-Cookie") or []
    return raw_headers.getlist("Set-Cookie") or []


def try_login_with_sid(base_url, username, password, sid, token):
    data = {"username": username, "password": password, "Login": "Login"}
    if token:
        data["user_token"] = token
    resp = requests.post(
        f"{base_url}/login.php",
        data=data,
        cookies={"PHPSESSID": sid},
        timeout=15,
    )
    return ("Logout" in resp.text), resp


def main(base_url, username, password):
    r = requests.get(f"{base_url}/login.php", timeout=15)
    raw_cookies = get_all_set_cookie(r)

    print("Raw Set-Cookie headers on the GET response:")
    for c in raw_cookies:
        print(" ", c)

    sids = []
    for c in raw_cookies:
        first_pair = c.split(";", 1)[0].strip()
        if first_pair.startswith("PHPSESSID="):
            sids.append(first_pair.split("=", 1)[1])

    token_match = TOKEN_RE.search(r.text)
    token = token_match.group(1) if token_match else None

    print("\nCandidate PHPSESSIDs found:", sids)
    print("CSRF token scraped from body:", token)

    if not sids:
        print("\nNo PHPSESSID cookies found at all -- something else is wrong.")
        return

    print("\n--- Trying login under each candidate session independently ---")
    any_success = False
    for sid in sids:
        ok, resp = try_login_with_sid(base_url, username, password, sid, token)
        print(f"sid={sid}: {'SUCCESS (Logout link found)' if ok else 'fail'}")
        any_success = any_success or ok

    if not any_success:
        print(
            "\nNeither candidate session worked with the scraped token. This "
            "means the token isn't cleanly tied to either Set-Cookie in this "
            "response -- worth trying a completely different approach (e.g. "
            "seeding an authenticated session file directly via `docker exec`, "
            "bypassing login.php's CSRF flow entirely)."
        )
    else:
        print(
            "\nAt least one candidate worked -- the fix is to explicitly use "
            "THAT specific PHPSESSID (not whichever a standard cookie jar "
            "happens to keep) when scraping the token and logging in."
        )


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="password")
    args = ap.parse_args()
    main(args.url.rstrip("/"), args.user, args.password)
