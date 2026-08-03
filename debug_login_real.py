"""Tests DVWA login using the ACTUAL harness.py DVWAClient class -- the
exact same login flow (including the second _set_security() call AFTER
login, which debug_login_v2.py doesn't do) that orchestrator.py uses for
real. Run this against every target before trusting a multi-WAF run.

Run: python debug_login_real.py
"""

from harness import DVWAClient, DVWALoginError

TARGETS = [
    ("crs-apache (8080)", "http://localhost:8080"),
    ("safeline (8082)", "http://localhost:8082"),
    ("openappsec (8083)", "http://localhost:8083"),
    ("direct (4280)", "http://localhost:4280"),
]

for name, url in TARGETS:
    print(f"--- {name} ---")
    try:
        client = DVWAClient(url, "admin", "password", "low")
        print(f"  OK -- logged in successfully, security cookie set to 'low'")
    except DVWALoginError as e:
        print(f"  FAILED: {e}")
    except Exception as e:
        print(f"  ERROR (not a login failure, something else): {type(e).__name__}: {e}")
    print()
