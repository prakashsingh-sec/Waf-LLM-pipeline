"""Traces the login flow step by step WITH the security=low cookie set
from the very start (matching harness.py's current approach), printing
session state at every step, to see exactly what's still going wrong.

Run: python debug_login_v2.py --url http://localhost:4280
"""

import argparse
import re

import requests

TOKEN_RE = re.compile(r"user_token['\"]\s+value=['\"]([a-f0-9]+)['\"]")


def show_cookies(label, s):
    print(f"  [{label}] cookies: {s.cookies.get_dict()}")


def main(base_url, username, password):
    s = requests.Session()
    s.cookies.set("security", "low", domain="localhost", path="/")
    print("--- security cookie preset to 'low' ---")
    show_cookies("initial", s)

    print("\n--- GET login.php (#1, warm-up) ---")
    r1 = s.get(f"{base_url}/login.php", timeout=15)
    show_cookies("after GET #1", r1.raw.headers.get("Set-Cookie") and s or s)
    print("  raw Set-Cookie:", r1.raw.headers.get_all("Set-Cookie") if hasattr(r1.raw.headers, "get_all") else r1.raw.headers.getlist("Set-Cookie"))

    print("\n--- GET login.php (#2, scrape token) ---")
    r2 = s.get(f"{base_url}/login.php", timeout=15)
    show_cookies("after GET #2", s)
    print("  raw Set-Cookie:", r2.raw.headers.get_all("Set-Cookie") if hasattr(r2.raw.headers, "get_all") else r2.raw.headers.getlist("Set-Cookie"))
    token_match = TOKEN_RE.search(r2.text)
    token = token_match.group(1) if token_match else None
    print("  token scraped:", token)

    print("\n--- POST login.php ---")
    data = {"username": username, "password": password, "Login": "Login"}
    if token:
        data["user_token"] = token
    r3 = s.post(f"{base_url}/login.php", data=data, timeout=15)
    show_cookies("after POST", s)
    print("  raw Set-Cookie:", r3.raw.headers.get_all("Set-Cookie") if hasattr(r3.raw.headers, "get_all") else r3.raw.headers.getlist("Set-Cookie"))
    print("  final status:", r3.status_code, "| final url:", r3.url)
    print("  'Logout' present:", "Logout" in r3.text)
    print("  'Login failed' present:", "Login failed" in r3.text)
    print("\nFirst 1500 chars of final response:\n", r3.text[:1500])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="password")
    args = ap.parse_args()
    main(args.url.rstrip("/"), args.user, args.password)
