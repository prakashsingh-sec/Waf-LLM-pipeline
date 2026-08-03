"""Narrower diagnostic than debug_session.py -- isolates the login step
itself, since debug_session.py revealed the pipeline's sessions are never
actually getting authenticated (every vulnerability-page request redirects
back to login.php).

Prints:
  - the raw login form fields DVWA actually served (name/value pairs)
  - whether a CSRF token field is present and what our regex extracted
  - the final URL and a signal of success/failure after POSTing login
  - the actual response body if login failed, so we can see DVWA's error

Run: python debug_login.py --url http://localhost:4280 --user admin --password password
"""

import argparse
import re
import requests

TOKEN_RE = re.compile(r"user_token['\"]\s+value=['\"]([a-f0-9]+)['\"]")
INPUT_RE = re.compile(r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>', re.IGNORECASE)


def main(base_url, username, password):
    s = requests.Session()

    print(f"--- GET {base_url}/login.php ---")
    page = s.get(f"{base_url}/login.php", timeout=15)
    print("status:", page.status_code, "| cookies:", s.cookies.get_dict())

    print("\n--- input fields found on login form ---")
    for m in INPUT_RE.finditer(page.text):
        print(" ", m.group(0)[:120])

    token_match = TOKEN_RE.search(page.text)
    print("\nuser_token regex match:", token_match.group(1) if token_match else "NONE FOUND")

    data = {"username": username, "password": password, "Login": "Login"}
    if token_match:
        data["user_token"] = token_match.group(1)
    print("\nPOSTing login with data:", data)

    resp = s.post(f"{base_url}/login.php", data=data, timeout=15, allow_redirects=True)
    print("\n--- after login POST ---")
    print("final URL:", resp.url)
    print("status:", resp.status_code, "| cookies:", s.cookies.get_dict())

    if "Logout" in resp.text:
        print("\n RESULT: Logout link found -- LOGIN SUCCEEDED")
    elif "login.php" in resp.url or "Login" in resp.text[:2000]:
        print("\n RESULT: still looks like the login page -- LOGIN FAILED")
        # Try to surface DVWA's own error message if present
        err = re.search(r'class=["\']?(?:pull-left\s+)?login_error["\']?[^>]*>([^<]+)', resp.text)
        if err:
            print("DVWA error message:", err.group(1).strip())
        print("\nFirst 1000 chars of response:\n", resp.text[:1000])
    else:
        print("\n RESULT: ambiguous, inspect manually below")
        print(resp.text[:1000])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="password")
    args = ap.parse_args()
    main(args.url.rstrip("/"), args.user, args.password)
