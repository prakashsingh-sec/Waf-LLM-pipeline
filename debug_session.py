"""Diagnostic: confirms whether the harness's DVWA sessions are actually
running at security_level: low, on BOTH the WAF path and the direct path.

DVWA sets a cookie literally named `security` once security.php's form is
successfully submitted -- that cookie's value is ground truth for what
security level is actually active for a given session, independent of
whatever config.yaml says we asked for.

Run: python debug_session.py --config config.yaml
"""

import argparse
import yaml

from harness import DVWAClient


def check(label, base_url, username, password, level):
    print(f"\n=== {label} ({base_url}) ===")
    client = DVWAClient(base_url, username, password, level)
    cookies = client.session.cookies.get_dict()
    print("cookies after login + set_security:", cookies)
    active = cookies.get("security", "<no security cookie set!>")
    print(f"ACTIVE security level: {active}  (requested: {level})")

    # Manual SQLi probe, raw response, regardless of the pipeline's oracle logic
    resp = client.session.get(
        f"{base_url}/vulnerabilities/sqli/", params={"id": "1", "Submit": "Submit"}, timeout=15
    )
    print(f"SQLi probe (id=1) status: {resp.status_code}, body length: {len(resp.text)}")
    snippet_start = resp.text.find("Surname")
    if snippet_start == -1:
        snippet_start = resp.text.find("First name")
    if snippet_start != -1:
        print("Found result snippet:", resp.text[max(0, snippet_start - 60): snippet_start + 60])
    else:
        print("No 'First name'/'Surname' found in response -- SQLi query likely didn't execute as expected.")
        print("First 500 chars of body:\n", resp.text[:500])

    return client


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.yaml")
    args = ap.parse_args()

    cfg = yaml.safe_load(open(args.config))
    dvwa_cfg = cfg["dvwa"]

    check("WAF path", dvwa_cfg["waf_base_url"], dvwa_cfg["username"], dvwa_cfg["password"], dvwa_cfg["security_level"])
    check("Direct path", dvwa_cfg["direct_base_url"], dvwa_cfg["username"], dvwa_cfg["password"], dvwa_cfg["security_level"])
