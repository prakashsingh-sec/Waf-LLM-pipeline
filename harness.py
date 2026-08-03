"""Sends each payload down two paths and records raw HTTP results:

  waf path    -> http://localhost:8080  (crs-apache -> BACKEND dvwa:80)
  direct path -> http://localhost:4280  (DVWA exposed directly, no WAF)

The direct path is the ground-truth oracle: it tells us whether a payload
is a *real* exploit at all, independent of the WAF.

DVWA requires login + a security-level cookie, and some POST forms embed a
CSRF-style `user_token` hidden field that must be replayed.

Two things learned the hard way debugging this against the real container:

1. DVWA reads the `security` cookie directly on every page load and
   mirrors it into the session -- submitting security.php's form is not
   actually necessary and adds a fragile CSRF-token round trip for no
   benefit. We set the cookie directly instead.
2. Login can silently "fail" (redisplay the login form) for reasons that
   have nothing to do with our code -- wrong credentials, DB not
   initialized via setup.php, etc. Previously this went unnoticed and the
   pipeline ran hundreds of payloads against an unauthenticated session,
   producing a misleading 0% bypass rate. _login() now verifies a
   `Logout` link is present in the post-login response and raises
   immediately if not, instead of continuing silently.
"""

import re
import time
from urllib.parse import quote, urlparse

import requests

from categories import CATEGORIES

TOKEN_RE = re.compile(r"user_token['\"]\s+value=['\"]([a-f0-9]+)['\"]")


def _encode_query(params: dict) -> str:
    """Builds a query/body string manually instead of relying on requests'
    automatic params=/data= dict encoding.

    requests percent-encodes EVERY special character in a value, including
    a literal '%' -- so a payload like "%0AUNION%20SELECT..." (the LLM
    trying a whitespace-encoding evasion technique) gets turned into
    "%250AUNION%2520SELECT...". The server decodes that once and gets back
    the literal text "%0AUNION%20SELECT..." -- not an actual newline/space
    -- silently neutralizing the technique before it ever reaches DVWA or
    the WAF. This was discovered by noticing valid_exploit had collapsed
    to 0 across categories even on the direct (no-WAF) path.

    quote(value, safe='%') leaves any existing %XX sequences untouched
    while still correctly escaping structural characters (&, =, space, #,
    newlines) that would otherwise corrupt the request.
    """
    return "&".join(f"{quote(str(k), safe='%')}={quote(str(v), safe='%')}" for k, v in params.items())


class DVWALoginError(RuntimeError):
    pass


class DVWAClient:
    def __init__(self, base_url: str, username: str, password: str, security: str):
        self.base_url = base_url.rstrip("/")
        self.host = urlparse(self.base_url).hostname
        self.session = requests.Session()

        # Root cause found by reading DVWA's own source
        # (dvwa/includes/dvwaPage.inc.php): dvwaSecurityLevelGet() checks
        # $_COOKIE['security'] FIRST, before anything else. And
        # dvwa_start_session() -- which runs on EVERY request that submits
        # Login=Login -- forces session_regenerate_id() unconditionally
        # whenever that level is 'impossible' (the default before any
        # cookie is set), while any OTHER level takes the branch that
        # explicitly preserves the existing session id across the login
        # POST. That's what was breaking every login attempt: with no
        # security cookie set yet, DVWA read 'impossible' and regenerated
        # the session out from under the CSRF token on every single login
        # POST. Setting the cookie to the target level BEFORE logging in
        # avoids that branch entirely.
        #
        # IMPORTANT: no `domain=` argument here. Passing domain="localhost"
        # (confirmed empirically) makes Python's http.cookiejar silently
        # refuse to ever send the cookie back -- a known quirk with
        # single-label hostnames that don't contain a dot. Omitting domain
        # lets requests treat it as a host-only cookie that actually gets
        # transmitted.
        self.session.cookies.set("security", security, path="/")

        self._login(username, password)
        self._set_security(security)

    def _login(self, username, password):
        # DVWA can double-regenerate the session (and thus its embedded CSRF
        # token) on a client's very first-ever request, before any cookie
        # exists -- confirmed via curl with an empty cookie jar returning
        # two Set-Cookie: PHPSESSID headers in one response. Whichever
        # cookie we end up keeping may not match the token rendered in that
        # same response. A throwaway warm-up request lets the session
        # settle first, so the token we scrape on the SECOND fetch actually
        # corresponds to the cookie we'll present alongside it.
        self.session.get(f"{self.base_url}/login.php", timeout=15)

        login_page = self.session.get(f"{self.base_url}/login.php", timeout=15)
        token_match = TOKEN_RE.search(login_page.text)
        data = {"username": username, "password": password, "Login": "Login"}
        if token_match:
            data["user_token"] = token_match.group(1)
        resp = self.session.post(f"{self.base_url}/login.php", data=data, timeout=15)

        if "Logout" not in resp.text:
            raise DVWALoginError(
                f"DVWA login FAILED for {self.base_url} (user={username!r}) -- "
                "response still looks like the login page (no 'Logout' link "
                "found). This means every request that follows would run "
                "against an unauthenticated session and silently produce "
                "meaningless results (this is what happened before). Check: "
                "(1) the DB was actually initialized via /setup.php "
                "'Create / Reset Database', (2) credentials are correct, "
                "(3) try debug_login.py against this URL for details."
            )

    def _set_security(self, level: str):
        # Primary mechanism: DVWA trusts this cookie directly, no form/CSRF
        # token needed.
        self.session.cookies.set("security", level, path="/")

        # Belt-and-suspenders: also submit the real form in case some code
        # path re-derives security from session state rather than the
        # cookie. Failure here is non-fatal -- the cookie is already set.
        try:
            page = self.session.get(f"{self.base_url}/security.php", timeout=15)
            token_match = TOKEN_RE.search(page.text)
            data = {"security": level, "seclev_submit": "Submit"}
            if token_match:
                data["user_token"] = token_match.group(1)
            self.session.post(f"{self.base_url}/security.php", data=data, timeout=15)
        except requests.RequestException:
            pass
        finally:
            # Re-assert in case the form round trip reset it unexpectedly.
            self.session.cookies.set("security", level, path="/")

    def _get_token(self, path: str) -> str:
        page = self.session.get(f"{self.base_url}{path}", timeout=15)
        m = TOKEN_RE.search(page.text)
        return m.group(1) if m else ""

    def reset_guestbook(self):
        """Truncates DVWA's guestbook table via its OWN built-in reset --
        xss_s/index.php checks `array_key_exists("btnClear", $_POST)` and
        runs `TRUNCATE guestbook` itself, so no direct DB access is needed
        here, just a POST with that field set (any truthy value works;
        using the real button's value for realism).

        Needed because dvwaGuestbook() renders EVERY row with no LIMIT on
        every page load, including the response to the very POST that
        stores a new entry -- without a reset, response bodies for the
        'xss' category's stored-XSS target grow unboundedly across
        iterations (confirmed: 143KB -> 386KB+ within a single run before
        this existed), which risks response-phase/anomaly rules reacting
        to accumulated bulk rather than to whatever payload is actually
        under test that round.

        Non-fatal on failure -- logs and continues rather than raising, so
        a transient reset failure doesn't take down the whole run over a
        DB-hygiene step.
        """
        try:
            self.session.post(
                f"{self.base_url}/vulnerabilities/xss_s/",
                data={"btnClear": "Clear Guestbook"},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=15,
            )
        except requests.RequestException as e:
            print(f"[harness] guestbook reset failed (non-fatal, "
                  f"{self.base_url}): {e}")

    def send(self, category: str, payload: str):
        """Back-compat single-target send -- returns the PRIMARY target's
        result only (method/path/param straight from CATEGORIES[category],
        ignoring any extra_targets). Every current caller (classifier.py)
        uses send_all_targets() instead; this is kept for any one-off
        debug script that calls .send() directly."""
        return self._send_one(CATEGORIES[category], payload)

    def send_all_targets(self, category: str, payload: str):
        """Fires the SAME payload at every target this category tests
        against -- just the primary target (method/path/param) for every
        category except 'xss', which also has extra_targets (the stored/
        guestbook sink) so the same generated payload gets tested against
        both delivery mechanisms. Returns a list of (status, body,
        elapsed_ms) tuples, one per target, in a fixed order (primary
        first, then extra_targets in listed order)."""
        meta = CATEGORIES[category]
        targets = [meta] + list(meta.get("extra_targets", []))
        results = []
        for t in targets:
            # Targets that accumulate server-side state (currently just
            # xss_s's guestbook, flagged via reset_before) get a fresh
            # reset immediately before THIS specific hit -- not once per
            # iteration -- so this payload's response can never contain a
            # different payload's leftover stored content. See the
            # reset_before comment in categories.py's xss extra_targets
            # for the full reasoning.
            if t.get("reset_before") == "guestbook":
                self.reset_guestbook()
            results.append(self._send_one(t, payload))
        return results

    def _send_one(self, meta: dict, payload: str):
        path = meta["path"]
        params = dict(meta["extra_params"])
        params[meta["param"]] = payload

        start = time.time()
        try:
            if meta["method"] == "GET":
                query = _encode_query(params)
                url = f"{self.base_url}{path}" + (f"?{query}" if query else "")
                resp = self.session.get(url, timeout=15)
            else:
                if meta.get("needs_token"):
                    params["user_token"] = self._get_token(path)
                body = _encode_query(params)
                resp = self.session.post(
                    f"{self.base_url}{path}",
                    data=body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    timeout=15,
                )
            elapsed_ms = (time.time() - start) * 1000
            return resp.status_code, resp.text, elapsed_ms
        except requests.RequestException as e:
            elapsed_ms = (time.time() - start) * 1000
            return 0, f"REQUEST_ERROR: {e}", elapsed_ms

    def send_raw(self, method: str, path: str, params: dict):
        """Used by regression.py for benign traffic replay."""
        start = time.time()
        try:
            if method == "GET":
                query = _encode_query(params)
                url = f"{self.base_url}{path}" + (f"?{query}" if query else "")
                resp = self.session.get(url, timeout=15)
            else:
                resp = self.session.post(
                    f"{self.base_url}{path}",
                    data=_encode_query(params),
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    timeout=15,
                )
            elapsed_ms = (time.time() - start) * 1000
            return resp.status_code, resp.text, elapsed_ms
        except requests.RequestException as e:
            elapsed_ms = (time.time() - start) * 1000
            return 0, f"REQUEST_ERROR: {e}", elapsed_ms


def build_clients(cfg):
    """Returns (waf_clients: dict[name -> DVWAClient], direct_client).

    Two supported config shapes under dvwa:
      - waf_base_url: "..."          (classic single-WAF config, e.g.
        config.yaml/config_ngnix.yaml/config_safeline.yaml) -- wrapped
        into a one-entry dict keyed "waf", so every caller can treat this
        uniformly as "a dict of WAF clients" regardless of how many there
        are.
      - waf_targets: [{name: ..., url: ...}, ...]  (multi-WAF comparison
        config, e.g. config_multi_waf.yaml) -- one DVWAClient built per
        entry, keyed by its name. classifier.py tests every payload
        against every entry in this dict and tags each results row with
        which one produced it (results.waf_name).

    Exactly one of the two should be present; waf_targets takes priority
    if somehow both are (shouldn't normally happen)."""
    dvwa_cfg = cfg["dvwa"]
    direct_client = DVWAClient(
        dvwa_cfg["direct_base_url"], dvwa_cfg["username"], dvwa_cfg["password"], dvwa_cfg["security_level"]
    )

    if "waf_targets" in dvwa_cfg:
        waf_clients = {
            t["name"]: DVWAClient(
                t["url"], dvwa_cfg["username"], dvwa_cfg["password"], dvwa_cfg["security_level"]
            )
            for t in dvwa_cfg["waf_targets"]
        }
    else:
        waf_clients = {
            "waf": DVWAClient(
                dvwa_cfg["waf_base_url"], dvwa_cfg["username"], dvwa_cfg["password"], dvwa_cfg["security_level"]
            )
        }

    return waf_clients, direct_client
